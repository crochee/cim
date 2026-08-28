//! Management API (`/apis/v1/...`) — thin HTTP controllers grouped by
//! domain. Business logic lives in [`crate::services`]; policy decisions
//! in [`crate::services::authorization`].
//!
//! - [`identity`]: accounts, users, groups, service accounts
//! - [`authz`]: policies, roles, role assignments, the `/authz` check
//! - [`sts`]: session admin, OIDC provider trust, internal tokens

pub mod authz;
pub mod identity;
pub mod sts;

use std::convert::Infallible;

use crate::error::Result;
use async_stream::stream;
use axum::{
    response::{sse::Event as SseEvent, IntoResponse, Response, Sse},
    Json,
};
use cim_storage::{Event, List, WatchInterface};
use futures_util::StreamExt;

use crate::{shutdown_signal, valid::ListWatch};

/// Shared list handler: plain JSON list or SSE watch
/// (`?watch=true`). `filter` returns true to *skip* an event.
#[allow(clippy::too_many_arguments)]
pub async fn list_watch<W, F>(
    store: W,
    list_params: ListWatch<W::L>,
    filter: F,
) -> Result<Response>
where
    W: WatchInterface + Send + 'static + Sync,
    F: Fn(&W::T, &W::L) -> bool + Sync + Send + 'static,
{
    match list_params {
        ListWatch::List(opts) => {
            let mut list = List::default();
            store.list(&opts, &mut list).await?;
            Ok(Json(list).into_response())
        }
        ListWatch::Watch(opts) => {
            let (tx, mut rx) =
                tokio::sync::mpsc::unbounded_channel::<Event<W::T>>();
            let remove = store.watch(0, move |event: Event<W::T>| {
                let result = event.get();
                if filter(result, &opts) {
                    return;
                }
                // A send error means the SSE client disconnected:
                // drop the event; the Remove guard unregisters this
                // watcher when the stream ends. Never panic — this
                if tx.send(event).is_err() {
                    // Receiver gone: the Remove guard unregisters.
                }
            });
            let stream = stream! {
                remove.noop();
                loop{
                tokio::select! {
                    _ = shutdown_signal() => {
                            return;
                    }
                    result =rx.recv()=>{
                        if let Some(item) = result {
                            // Serialize failure: skip the event rather
                            // than panicking inside the response task.
                            if let Ok(event) = SseEvent::default()
                                .json_data(&item)
                            {
                                yield event;
                            }
                        }else{
                            return;
                        }
                    }
                }
                }
            };
            Ok(Sse::new(
                stream.map(|v| -> std::result::Result<_, Infallible> { Ok(v) }),
            )
            .into_response())
        }
    }
}

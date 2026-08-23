//! Audit trail queries. The store is append-only, so this exposes a
//! plain list (no watch stream).

use crate::error::Result;
use axum::{
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use cim_slo::errors;
use cim_storage::audit_event::ListParams;

use cim_storage::Interface;

use crate::{
    auth::Info, services::authorization::account_context, valid::ListWatch,
    AppState,
};

pub fn new_router(state: AppState) -> Router {
    Router::new()
        .route("/audit_events", get(list_audit_event))
        .with_state(state)
}

async fn list_audit_event(
    mut info: Info,
    app: AppState,
    list_params: ListWatch<ListParams>,
) -> Result<Response> {
    let target = info.default_account();
    info.is_allow(&app, account_context(&target)).await?;
    match list_params {
        ListWatch::List(opts) => {
            let mut list = cim_storage::List::default();
            app.store.audit.list(&opts, &mut list).await?;
            Ok(Json(list).into_response())
        }
        ListWatch::Watch(_) => {
            Err(errors::bad_request("audit trail does not support watch")
                .into())
        }
    }
}

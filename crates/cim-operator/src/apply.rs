//! Kubebuilder-style server-side-apply helpers shared by every
//! reconciler.
//!
//! Two helpers cover every non-trivial write path:
//!
//! - [`apply`] — `create or patch` via server-side apply, using
//!   [`FIELD_MANAGER`] so concurrent reconciles converge cleanly
//!   through the apiserver's field-manager accounting.
//! - [`apply_with`] — same shape, but the caller supplies a
//!   custom [`kube::api::PatchParams`] (e.g. `force()` to take
//!   over a field owned by another controller).
//!
//! Anything more elaborate (typed status conditions, structured
//! status patches) lives in the reconciler that needs it; the
//! helpers stay minimal so callers do not need to learn a second
//! vocabulary to read a reconcile pass.

use std::fmt::Debug;

use anyhow::{Context, Result};
use kube::api::{Api, Patch, PatchParams};
use kube::Resource;
use serde::{de::DeserializeOwned, Serialize};

/// the string changes ownership for cluster-side adoption of
/// pre-existing fields, so keep it stable across releases.
pub const FIELD_MANAGER: &str = "cim-operator";

/// Server-side-apply (`create or patch`) the supplied owned object.
///
/// Every child resource is upserted through SSA so two operators
/// racing on the same object resolve cleanly via the apiserver's
/// field-manager accounting.
pub async fn apply<K>(api: &Api<K>, name: &str, obj: &K) -> Result<()>
where
    K: Resource
        + Clone
        + Debug
        + Serialize
        + DeserializeOwned
        + Send
        + Sync
        + 'static,
    <K as Resource>::DynamicType: Default,
{
    let pp = PatchParams::apply(FIELD_MANAGER);
    apply_with(api, name, obj, &pp).await
}

/// Like [`apply`] but lets callers supply their own
/// [`PatchParams`] (e.g. `force()`). The caller is responsible
/// for keeping `FIELD_MANAGER` consistent.
pub async fn apply_with<K>(
    api: &Api<K>,
    name: &str,
    obj: &K,
    pp: &PatchParams,
) -> Result<()>
where
    K: Resource
        + Clone
        + Debug
        + Serialize
        + DeserializeOwned
        + Send
        + Sync
        + 'static,
    <K as Resource>::DynamicType: Default,
{
    api.patch(name, pp, &Patch::Apply(obj))
        .await
        .with_context(|| {
            format!(
                "SSA apply of {}/{} failed",
                K::kind(&Default::default()),
                name
            )
        })?;
    Ok(())
}

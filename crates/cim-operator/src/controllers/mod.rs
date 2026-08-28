//! Sub-reconcilers for the four child resources owned by a
//! `Cim`.
//!
//! Each module exposes a `Controller` (or `Controller`-shaped
//! struct) plus a typed `reconcile(...)` method. The top-level
//! orchestrator ([`crate::controller::cim`]) calls them in the
//! order reconcile.md §3 prescribes, then aggregates the
//! conditions + child status into the `CimStatus` it patches
//! back on the CR.

pub mod database;
pub mod key_rotation;
pub mod migration;
pub mod server;
pub mod tls;
pub mod web;

// Re-export `kube::runtime::controller::Action` so children can
// spell `controllers::Action::requeue(...)` without importing
// `kube`.
pub use kube::runtime::controller::Action;

use k8s_openapi::api::batch::v1::Job;
use kube::api::Api;

/// First container image of a Job's pod template, if rendered.
pub(crate) fn job_pod_image(job: &Job) -> Option<&str> {
    job.spec
        .as_ref()
        .and_then(|spec| spec.template.spec.as_ref())
        .and_then(|pod| pod.containers.first())
        .and_then(|container| container.image.as_deref())
}

/// Job pod templates are immutable: when `spec.server.tag` changes
/// after a one-shot Job already exists (deploy scripts patch the CR
/// right after applying it), the stale Job can never converge —
/// SSA re-apply of the new template is rejected and a pending Job
/// blocks forever pulling the old image. Delete such Jobs so the
/// next reconcile re-renders them with the current image. Callers
/// must keep succeeded Jobs out of this path: success is durable
/// regardless of which image produced it.
///
/// Returns `true` when the Job was deleted.
pub(crate) async fn delete_drifted_job(
    api: &Api<Job>,
    name: &str,
    existing: &Job,
    desired_image: &str,
) -> anyhow::Result<bool> {
    if job_pod_image(existing) == Some(desired_image) {
        return Ok(false);
    }
    api.delete(name, &kube::api::DeleteParams::default())
        .await?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use k8s_openapi::api::core::v1::Container;

    fn job_with_image(image: &str) -> Job {
        Job {
            spec: Some(k8s_openapi::api::batch::v1::JobSpec {
                template: k8s_openapi::api::core::v1::PodTemplateSpec {
                    spec: Some(k8s_openapi::api::core::v1::PodSpec {
                        containers: vec![Container {
                            image: Some(image.to_string()),
                            ..Default::default()
                        }],
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn job_pod_image_reads_first_container() {
        assert_eq!(
            job_pod_image(&job_with_image("cim-ops:0.1.1")),
            Some("cim-ops:0.1.1")
        );
        assert_eq!(job_pod_image(&Job::default()), None);
    }
}

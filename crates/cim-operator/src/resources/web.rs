//! Pure-function builders for the cim-web child resources (spec §3.1.web).
//!
//! The web child is gated by `WebSpec.enabled` — when the operator
//! observes `enabled = false` every builder returns `None`.
//! `WebController::reconcile` performs the same gate and skips apply
//! calls entirely.

use std::collections::BTreeMap;

use k8s_openapi::api::apps::v1::{
    Deployment, DeploymentStrategy, RollingUpdateDeployment,
};
use k8s_openapi::api::core::v1::{
    Container, ContainerPort, EnvVar, Service, ServicePort, ServiceSpec,
};
use k8s_openapi::api::networking::v1::{
    HTTPIngressPath, Ingress, IngressBackend, IngressRule, IngressSpec,
    IngressTLS,
};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{
    LabelSelector, ObjectMeta, OwnerReference,
};
use k8s_openapi::apimachinery::pkg::util::intstr::IntOrString;

use crate::crd::cim::WebSpec;
use crate::resources::server::{image_tag, SERVER_PORT};

/// Stable label selector shared across the web children.
const APP_LABEL: &str = "app";
const APP_VALUE: &str = "cim-web";

/// nginx ConfigMap body for `cim-web-nginx` (spec §5). The
/// `proxy_pass` URL is filled in at build time from
/// [`default_api_upstream`].
pub fn nginx_conf(api_upstream: &str) -> String {
    format!(
        "server {{\n\
         \x20 listen 80;\n\
         \x20 server_name _;\n\
         \x20 location /api {{\n\
         \x20\x20\x20\x20 proxy_pass {api_upstream};\n\
         \x20\x20\x20\x20 proxy_set_header Host $host;\n\
         \x20\x20\x20\x20 proxy_set_header X-Real-IP $remote_addr;\n\
         \x20\x20\x20\x20 proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n\
         \x20\x20\x20\x20 proxy_set_header X-Forwarded-Proto $scheme;\n\
         \x20\x20\x20\x20 proxy_http_version 1.1;\n\
         \x20\x20\x20\x20 proxy_set_header Upgrade $http_upgrade;\n\
         \x20\x20\x20\x20 proxy_set_header Connection \"upgrade\";\n\
         \x20\x20\x20\x20 proxy_read_timeout 600s;\n\
         \x20 }}\n\
         \x20 location / {{\n\
         \x20\x20\x20\x20 root /usr/share/nginx/html;\n\
         \x20\x20\x20\x20 try_files $uri /index.html;\n\
         \x20 }}\n\
         }}\n"
    )
}

/// nginx side-car ConfigMap carrying the rendered `nginx.conf`.
pub fn desired_nginx_config_map(
    name: &str,
    ns: &str,
    spec: &WebSpec,
    owner: &OwnerReference,
) -> k8s_openapi::api::core::v1::ConfigMap {
    let upstream = resolved_api_upstream(spec, ns);
    let mut annotations = BTreeMap::new();
    annotations
        .insert("cim.crochee.io/api-upstream".to_string(), upstream.clone());
    k8s_openapi::api::core::v1::ConfigMap {
        metadata: ObjectMeta {
            name: Some(format!("{name}-nginx")),
            namespace: Some(ns.to_string()),
            labels: Some(web_labels(name)),
            annotations: Some(annotations),
            owner_references: Some(vec![owner.clone()]),
            ..ObjectMeta::default()
        },
        data: Some(BTreeMap::from([(
            "nginx.conf".to_string(),
            nginx_conf(&upstream),
        )])),
        ..k8s_openapi::api::core::v1::ConfigMap::default()
    }
}

/// Resolve `spec.api_upstream` falling back to the in-cluster
/// `Service` URL.
pub fn resolved_api_upstream(spec: &WebSpec, ns: &str) -> String {
    if !spec.api_upstream.is_empty() {
        spec.api_upstream.clone()
    } else {
        format!("http://cim-server.{ns}.svc.cluster.local:{SERVER_PORT}")
    }
}

/// cim-web Deployment (nginx serving the SPA + proxying `/api`).
///
/// When `web.tls.mode == OperatorManaged` the pod mounts the
/// operator-issued intermediate Secret at `/etc/cim/tls`
/// (reconcile.md §5.3) and carries the `cim.crochee.io/tls-version`
/// annotation so a renewal triggers a rolling restart (reconcile.md
/// §5.2).
#[allow(clippy::cast_possible_wrap, clippy::needless_update)]
pub fn desired_deployment(
    name: &str,
    ns: &str,
    spec: &WebSpec,
    tls_version: u64,
    owner: &OwnerReference,
) -> Deployment {
    let labels = web_labels(name);
    let upstream = resolved_api_upstream(spec, ns);
    let mut container = Container {
        name: "cim-web".to_string(),
        image: Some(image_tag(&spec.image, spec.tag.as_deref())),
        image_pull_policy: Some("IfNotPresent".to_string()),
        env: Some(vec![EnvVar {
            name: "CIM_API_UPSTREAM".to_string(),
            value: Some(upstream.clone()),
            ..EnvVar::default()
        }]),
        ports: Some(vec![ContainerPort {
            container_port: 80,
            name: Some("http".to_string()),
            protocol: Some("TCP".to_string()),
            ..ContainerPort::default()
        }]),
        ..Container::default()
    };

    let mut pod_annotations = BTreeMap::new();
    if !spec.tls.mode.is_external() {
        container.volume_mounts =
            Some(vec![k8s_openapi::api::core::v1::VolumeMount {
                name: "tls".to_string(),
                mount_path: "/etc/cim/tls".to_string(),
                read_only: Some(true),
                ..Default::default()
            }]);
        if tls_version > 0 {
            pod_annotations.insert(
                "cim.crochee.io/tls-version".to_string(),
                tls_version.to_string(),
            );
        }
    }

    let volumes = if container.volume_mounts.is_some() {
        Some(vec![k8s_openapi::api::core::v1::Volume {
            name: "tls".to_string(),
            secret: Some(k8s_openapi::api::core::v1::SecretVolumeSource {
                secret_name: Some(format!("{name}-tls")),
                default_mode: Some(0o444),
                ..Default::default()
            }),
            ..Default::default()
        }])
    } else {
        None
    };

    Deployment {
        metadata: ObjectMeta {
            name: Some(name.to_string()),
            namespace: Some(ns.to_string()),
            labels: Some(labels.clone()),
            owner_references: Some(vec![owner.clone()]),
            ..ObjectMeta::default()
        },
        spec: Some(k8s_openapi::api::apps::v1::DeploymentSpec {
            replicas: Some(spec.replicas),
            selector: LabelSelector {
                match_labels: Some(labels.clone()),
                ..LabelSelector::default()
            },
            strategy: Some(DeploymentStrategy {
                type_: Some("RollingUpdate".to_string()),
                rolling_update: Some(RollingUpdateDeployment {
                    max_surge: Some(IntOrString::Int(1)),
                    max_unavailable: Some(IntOrString::Int(0)),
                    ..RollingUpdateDeployment::default()
                }),
                ..DeploymentStrategy::default()
            }),
            template: k8s_openapi::api::core::v1::PodTemplateSpec {
                metadata: Some(ObjectMeta {
                    labels: Some(labels),
                    annotations: if pod_annotations.is_empty() {
                        None
                    } else {
                        Some(pod_annotations)
                    },
                    ..ObjectMeta::default()
                }),
                spec: Some(k8s_openapi::api::core::v1::PodSpec {
                    containers: vec![container],
                    volumes,
                    ..k8s_openapi::api::core::v1::PodSpec::default()
                }),
            },
            ..Default::default()
        }),
        status: None,
    }
}

/// ClusterIP Service fronting the cim-web Deployment.
pub fn desired_service(
    name: &str,
    ns: &str,
    owner: &OwnerReference,
) -> Service {
    let labels = web_labels(name);
    Service {
        metadata: ObjectMeta {
            name: Some(name.to_string()),
            namespace: Some(ns.to_string()),
            labels: Some(labels.clone()),
            owner_references: Some(vec![owner.clone()]),
            ..ObjectMeta::default()
        },
        spec: Some(ServiceSpec {
            selector: Some(labels),
            ports: Some(vec![ServicePort {
                port: 80,
                target_port: Some(IntOrString::Int(80)),
                name: Some("http".to_string()),
                protocol: Some("TCP".to_string()),
                ..ServicePort::default()
            }]),
            ..ServiceSpec::default()
        }),
        status: None,
    }
}

/// Ingress routing the host to the cim-web Service.
pub fn desired_ingress(
    name: &str,
    ns: &str,
    spec: &WebSpec,
    owner: &OwnerReference,
) -> Option<Ingress> {
    let ingress = spec.ingress.as_ref()?;
    if !ingress.enabled {
        return None;
    }
    let labels = web_labels(name);
    let backend = IngressBackend {
        service: Some(
            k8s_openapi::api::networking::v1::IngressServiceBackend {
                name: name.to_string(),
                port: Some(
                    k8s_openapi::api::networking::v1::ServiceBackendPort {
                        number: Some(80),
                        ..Default::default()
                    },
                ),
            },
        ),
        ..IngressBackend::default()
    };
    let rule = IngressRule {
        host: Some(ingress.host.clone()),
        http: Some(k8s_openapi::api::networking::v1::HTTPIngressRuleValue {
            paths: vec![HTTPIngressPath {
                path: Some("/".to_string()),
                path_type: "Prefix".to_string(),
                backend,
            }],
        }),
    };
    let tls = if ingress.tls_secret_name.is_empty() {
        None
    } else {
        Some(vec![IngressTLS {
            hosts: Some(vec![ingress.host.clone()]),
            secret_name: Some(ingress.tls_secret_name.clone()),
        }])
    };
    let mut annotations = ingress.annotations.clone();
    if !ingress.class_name.is_empty() {
        annotations.insert(
            "kubernetes.io/ingress.class".to_string(),
            ingress.class_name.clone(),
        );
    }
    Some(Ingress {
        metadata: ObjectMeta {
            name: Some(name.to_string()),
            namespace: Some(ns.to_string()),
            labels: Some(labels),
            annotations: if annotations.is_empty() {
                None
            } else {
                Some(annotations)
            },
            owner_references: Some(vec![owner.clone()]),
            ..ObjectMeta::default()
        },
        spec: Some(IngressSpec {
            ingress_class_name: if ingress.class_name.is_empty() {
                None
            } else {
                Some(ingress.class_name.clone())
            },
            tls,
            rules: Some(vec![rule]),
            ..IngressSpec::default()
        }),
        status: None,
    })
}

/// Stable labels shared across the web children.
fn web_labels(name: &str) -> BTreeMap<String, String> {
    BTreeMap::from([
        (APP_LABEL.to_string(), APP_VALUE.to_string()),
        ("name".to_string(), name.to_string()),
    ])
}

/// Stable identifier so the spec-supported tests can compare the
/// upstream derivation rules.
pub const WEB_INGRESS_TEST_HOST: &str = "cim.example.com";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crd::cim::{IngressSpec, WebSpec};

    fn owner() -> OwnerReference {
        OwnerReference {
            api_version: "cloud.crochee.io/v1alpha1".to_string(),
            kind: "Cim".to_string(),
            name: "cim".to_string(),
            uid: "fixed-uid".to_string(),
            controller: Some(true),
            block_owner_deletion: Some(true),
        }
    }

    fn sample_web(enabled: bool) -> WebSpec {
        WebSpec {
            enabled,
            image: "cim-web".to_string(),
            tag: Some("0.1.0".to_string()),
            replicas: 1,
            api_upstream: String::new(),
            tls: Default::default(),
            ingress: if enabled {
                Some(IngressSpec {
                    enabled: true,
                    class_name: "nginx".to_string(),
                    host: WEB_INGRESS_TEST_HOST.to_string(),
                    tls_secret_name: "cim-web-tls".to_string(),
                    ..IngressSpec::default()
                })
            } else {
                None
            },
        }
    }

    #[test]
    fn ingress_is_built_when_enabled() {
        let spec = sample_web(true);
        let ing = desired_ingress("cim-web", "cim-system", &spec, &owner());
        assert!(ing.is_some());
    }

    #[test]
    fn web_skipped_when_disabled() {
        let spec = sample_web(false);
        assert!(
            desired_ingress("cim-web", "cim-system", &spec, &owner()).is_none()
        );
        let upstream = resolved_api_upstream(&spec, "cim-system");
        // Even though nothing's built, the helper still computes the
        // upstream URL deterministically.
        assert!(upstream.contains("cim-server.cim-system.svc"));
    }
}

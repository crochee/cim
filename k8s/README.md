# k8s 部署清单

本地 docker 部署测试 + 生产 k8s 部署共用的清单。文件结构:

- `server.yaml` — cim-server Deployment / Service / HPA / PDB
- `web.yaml`    — cim-web (nginx SPA 反代) Deployment / Service / Ingress
- `config.yaml` — server 端 ConfigMap (非密文运行时配置)
- `secret.example.yaml` — Secret 模板 (敏感字段, 实际部署走 SealedSecrets / ExternalSecrets)

## 本地 docker (开发自测)

镜像根目录构建:

```sh
# 镜像构建 (本地镜像源, 不 push)
docker build -f Dockerfile.server -t cim-server:dev .
docker build -f Dockerfile.web -t cim-web:dev .

# 或一键 (Makefile 封装)
make web-image && make rs        # rs = build + run server
```

数据库仍是 `make db-up` 启动 mariadb, server 容器通过 `docker run --network host`
或同名 docker network 注入 `DATABASE_URL`。

## 生产 k8s 部署

镜像 tag 由 CI 在 `kustomize edit set image` 或 helm values 中注入 (占位符
`{{IMAGE_TAG}}`)。推荐流程:

1. CI 构建并 push `cim-server:${GIT_SHA}` 与 `cim-web:${GIT_SHA}`
2. 占位符替换: `sed -i "s/{{IMAGE_TAG}}/${GIT_SHA}/g" k8s/*.yaml`
3. 注入 Secret (SealedSecrets / ExternalSecrets) - 不要把明文 commit
4. `kubectl apply -f k8s/`

关键设计:

- `runAsUser: 65532` / `runAsGroup: 65532` 与 Dockerfile.server 的 `USER 65532:65532` 对齐
  (distroless base-debian12:nonroot 内置 nonroot = uid/gid 65532)
- `readOnlyRootFilesystem: true` + 空目录卷 `/data` `/tmp` (server) `/var/cache/nginx` (web)
- `seccompProfile: RuntimeDefault` + `drop: ALL` capabilities
- 探针走 server 自带的 `/livez` `/readyz` HTTP 端点
- `STOPSIGNAL SIGINT` → server `tokio::signal::ctrl_c` 触发 graceful shutdown
- HPA: CPU 70% 阈值 (后续按真实负载调)
- PDB: `minAvailable: 1` 滚动升级期间至少保留一个可用副本
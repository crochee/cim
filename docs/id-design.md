# ID 设计评审：雪花 ID 与 UUID 的取舍（结合软删与大规模索引）

> 2026-08 · 多专家调研（ID 格式 / InnoDB 索引 / 软删模式 / IAM 业界实证），全部结论
> 追溯到一手来源（RFC、官方手册、项目源码），引用见文末。

## 1. 结论速览

针对目标「所有 id 使用雪花 id 和 uuid v4 的 string 格式」，业界证据支持**双轨制**，
按表的写入特征分配格式，而不是给所有表统一一种 id：

| 表类别 | id 方案 | 存储 | 理由 |
|---|---|---|---|
| 常规累积实体表（user/account/role/policy/group/client/…） | **雪花（sonyflake）u64，API 输出十进制字符串** | `BIGINT UNSIGNED`（维持现状） | 时间有序 → InnoDB 最右侧叶子追加，无页分裂风暴；8 字节主键被隐式复制进所有二级索引，最窄 |
| 协议/短生命周期对象（auth_request、auth_code，已是 CHAR(36)） | **UUID v4 字符串** | `CHAR(36)` 可接受（行数被 GC 约束） | RFC 9562 §8：需要不可猜测、不泄漏创建顺序的场景正是 v4 的定位；表小且短命，随机插入代价可忽略 |
| 若未来需要 uuid 形态的实体主键 | **UUID v7**，绝不是 v4 | MariaDB 原生 `UUID` 类型（10.7+，16 字节）或 `BINARY(16)` | RFC 9562 §6.13「SHOULD 以 128 位二进制存储」；MariaDB ≥10.10 对 v6+ 按时间序存；CHAR(36) v7 仍差 2.25 倍索引宽度 |

**明确否决**：把累积实体表主键换成 CHAR(36) 的 UUID v4 —— 被 RFC 9562（§2.1
「对 B-tree 的负面影响可以是 dramatic 的」）与 InnoDB 机制（随机插入 + 144 字节
utf8mb4 键宽 × 每个二级索引）双重否定；Percona 实测 char(36) 随机主键 ≈ 3 倍于
整数主键的磁盘占用、叶子页填充率 ~50% vs 90%。

「string 格式」是 **API 表层属性**：在 serde/axum 序列化边界完成，而不是把字符串
放进聚簇索引。API 侧 id 校验接受两种合法格式：十进制雪花串与 UUID v4。

## 2. 仓库现状审计（评审基线）

- 15 张实体表：`id BIGINT(20) UNSIGNED AUTO_INCREMENT PRIMARY KEY`，值由应用侧
  sonyflake 生成（`cim-slo/src/id.rs`，63 位 = 39 位时间/10ms + 8 位序列 + 16 位
  机器号），API 层以十进制字符串暴露 —— **Zitadel 同款方案**
  （`internal/id/sonyflake.go`：`strconv.FormatUint(id, 10)`）。
- `auth_request` / `auth_code`：`id CHAR(36)` 主键，短生命周期协议对象。
- 软删 sentinel 模式：`deleted BIGINT UNSIGNED NOT NULL DEFAULT 0`，删除时
  `UPDATE SET deleted = id, deleted_at = now()`；活行唯一性靠
  `UNIQUE(natural_key…, deleted)` 尾列表达（account.name、service_account.
  (account_id,name)、role_assignment.(role_id,principal_type,principal_id)、
  policy_role、sts_session.access_key_id、group_user、client.name）。
- 每表还有独立 `INDEX idx_deleted (deleted)`（几乎全 0，选择性极差）。
- 租户层级：`account` 表 `WITH RECURSIVE` CTE；策略评估链路 join
  policy/policy_role/role_assignment，全部带 `deleted = 0`。
- 分页：`LIMIT/OFFSET` + 正则校验的 `order_by`（默认 `created_at DESC`），
  `cim-storage/src/model.rs`。
- `audit_event`：append-only，无软删列 —— 与「硬删 + 审计日志」模式的一半重合。

## 3. ID 格式全景（一手来源对比）

| 格式 | 位布局 | 有序？ | 字符串形态 | 二进制 | 协调成本 |
|---|---|---|---|---|---|
| Twitter Snowflake | 41b 时间(ms) + 10b 机器 + 12b 序列 | ✅ k-sorted | 十进制 ≤19 位 | 8 B | 每实例唯一机器号（≤1024，实践中 ZooKeeper 分配）；时钟回拨拒发生成 |
| Sonyflake（本仓库） | 39b 时间(10ms) + 8b 序列 + 16b 机器 | ✅ 单调 | 十进制 ≤19 位 | 8 B | 16 位机器号（默认私网 IPv4 低 16 位）；内部 tick 单调不回退，序列耗尽则 sleep |
| Instagram 分片方案 | 41b 时间(ms) + 13b 逻辑分片 + 10b 序列 | ✅ | 十进制 ≤20 位 | 8 B | 无中心，但依赖分片序列 |
| UUID v4 | 122b 随机 | ❌ 均匀随机 | 36 位 hex-and-dash | 16 B | 无（CSPRNG 即可） |
| UUID v6 | v1 时间位重排，100ns | ✅ | 36 位 | 16 B | 无；RFC 明示新系统应直接用 v7 |
| **UUID v7** | **48b unix-ms 时间戳在最前 + 74b 随机（可选 12b 计数器保证毫秒内单调）** | ✅ 按原始字节排序 | 36 位 | 16 B 大端（MariaDB ≥10.10 原生 UUID 类型保序存储） | 无 |
| ULID | 48b 时间(ms) + 80b 随机 | ✅（文本与二进制皆字典序） | 26 位 Crockford base32 | 16 B | 无；同毫秒需 monotonic 工厂 |
| KSUID | 32b 时间(**秒**) + 128b 随机 | ⚠️ 宽松（秒级） | 27 位 base62 | 20 B | 无 |

要点：
- 碰撞不是问题（v4 122 位随机，10¹² 个 id 碰撞概率 ~10⁻¹³），**有序性才是**。
- RFC 9562 §2.1 在设计 v6/v7 前分析了 16 个既有实现（含 Snowflake/Sonyflake/
  ULID/KSUID/Instagram），结论：非时间有序的 UUID（v4）对 B-tree 索引局部性差，
  影响可以是数量级的（§6.11）。
- RFC 9562 §8：UUID 不得当作安全凭证；id 内嵌时间戳会泄漏创建顺序 ——
  **这正是 v4 仍被需要的场景**（不可猜测、顺序不可推断的协议 id）。
- KSUID 官方对比指出：64 位方案（Snowflake 系）为塞进 64 位付出了协调成本；
  ULID/v7/KSUID 用 16–20 字节换零协调。

## 4. InnoDB/MariaDB：主键与索引机制（为什么有序 + 窄是硬指标）

1. **聚簇索引即表**：行数据按主键序物理存放。顺序插入（auto_increment/snowflake/
   v7）追加最右侧叶子页，页 15/16 满、热页常驻缓冲池；随机插入（v4）命中随机叶子
   → 页分裂、页填充 1/2–15/16、脏页散布全树 —— 树超过内存后 MariaDB 官方文档
   给出的上限是「每秒几百次插入」。
2. **二级索引隐式携带主键**：每个二级索引记录尾部都复制完整主键值 —— 36 字符
   utf8mb4 主键（声明宽 144 字节）会让每个二级索引膨胀，JOIN 比较也走排序规则
   折叠而非整型比较。官方建议「主键保持短」。
3. **编码代价**：CHAR(36) utf8mb4 ≈ 144 字节声明宽 vs `BINARY(16)` 16 字节 vs
   BIGINT 8 字节。MySQL 8 有 `UUID_TO_BIN`，**MariaDB 没有**；MariaDB 的正解是
   10.7+ 原生 `UUID` 类型（16 字节，v6+ 自 10.10 不换字节序即时间序存储），
   11.7+ 甚至内置 `UUIDv4()/UUIDv7()` 函数（本仓库 docker 用 `mariadb:11`
   滚动标签，依赖次版本特性时需钉住版本）。
4. **量化基准**（厂商基准，佐证机制）：Percona 2500 万行实测 —— 随机 binary(16)
   主键 20G vs 时间序 13G vs BIGINT 15G；char(36) 主键表叶子页 399 vs 整型 99，
   重载后 1TB→450GB（≈2 倍碎片）。
5. **分页**：OFFSET 跳过的行仍需服务端计算（PostgreSQL 手册 §7.6 为一手出处）；
   keyset（`WHERE id > ? ORDER BY id LIMIT n`）为 O(log n + 页宽)。**单调主键使
   keyset 游标「免费」**（cursor = 上一页最后一个 id）。任何分页的 ORDER BY 都
   应带唯一 id 作 tiebreaker，否则 LIMIT 下顺序不确定。

## 5. 软删模式：sentinel 是 MariaDB 上唯一正确的 in-band 方案

| 模式 | 活行唯一性可表达？ | 代价 |
|---|---|---|
| A. `deleted_at TIMESTAMP NULL`（NULL=活） | ❌ MySQL/MariaDB/PG≤14 唯一索引视 NULL 互不相等 → 活行重复不受约束 | 每条 SELECT 都要记得谓词 |
| B. `is_deleted` 布尔 | ❌ `UNIQUE(key, is_deleted)` 只允许每个自然键**一行**死行，第二次软删即违约 | 同上 |
| C. **sentinel：`deleted <id 类型> NOT NULL DEFAULT 0`，删除时 `deleted = id`（本仓库）** | ✅ 活行=(key,0)，死行各携带自身 id → 无限次删除、恒好一行活行 | `deleted` 列与 id 同型，随 id 变宽 |
| D. 硬删 + append-only 审计表 | ✅ 普通 `UNIQUE(key)` 即可 | 查询干净、FK 语义恢复；代价是放弃「恢复」 |

- **MariaDB 无部分索引**（`CREATE INDEX` 语法不含 WHERE，官方文档用生成列方案
  引导）—— 因此 PG 的 `CREATE UNIQUE INDEX … WHERE deleted = 0` 模板在本库
  不可用；sentinel 与「PERSISTENT 生成列 `IF(deleted=0,key,NULL)` + UNIQUE」是
  仅有的两个 in-band 活行唯一方案，前者零额外列、已被全库采用，保留。
- sentinel 模式**与 id 格式无关**：id 换成 uuid/雪花字符串，只需 `deleted` 同型、
  哨兵 `'0'`（或 `''`）永不为真实 id 即可，所有唯一键语义原样保留。
- `deleted_at` 保留为人类/审计元数据，**绝不参与唯一键**（NULL 陷阱）。
- 独立 `idx_deleted`：绝大多数行 deleted=0，优化器会正确地弃用它走全表/覆盖扫描；
  其价值仅在稀有的 `deleted <> 0` 运维查询 —— 建议按 `information_schema.
  INDEX_STATISTICS` 实测后裁剪；活行过滤一律折入复合索引（例如 `account` 的
  `(name, deleted)` 即正确形状，`(parent_id, deleted)` 随层级模型退役）。
- 若产品只需要「谁在何时删了什么」而不需要真恢复：硬删 + 已有 `audit_event`
  （或 MariaDB `WITH SYSTEM VERSIONING` 系统版本表）能去掉每条查询的
  `deleted = 0` 谓词并恢复 FK 语义 —— 值得作为后续演进项评估。

## 6. IAM 业界实证（六家一手源码）

| 系统 | id 方案 | 存储 | 分页 | 备注 |
|---|---|---|---|---|
| Dex | crypto/rand base32 ~26 字符（**非 UUID**） | `text` PK（MySQL 重写为 `varchar(384)` 绕 767 字节索引限制） | 无（集合靠 GC 收敛） | offline_session/user_identity 用复合自然主键，无代理 id |
| Keycloak | `UUID.randomUUID().toString()` | `varchar(36)` | offset（first/max） | 维护者**明确拒绝** v7（随机性 + 创建时间泄漏，issue #30459）；性能抱怨见 discussion #32621，十年未改 |
| Ory Kratos/Hydra | uuid v4（Kratos 源码注释：「不可更改、不可指定，为分布式存储优化」） | PG 原生 `UUID` / MySQL `char(36)`；每表 `nid` 租户列 | **keyset（游标=uuid 字符串）** | 随机 id + keyset 是多租户 SaaS 的成熟组合 |
| SpiceDB | 无代理 id | 关系元组即复合 VARCHAR 主键 | — | Zanzibar 风格：自然键就是主键 |
| OpenFGA | ULID（store/model id）；tuple 用复合主键 + 每行 ULID 供变更排序 | `CHAR(26)` | ULID/changelog 时间序 | MySQL 上为字符串 id 的长度/排序规则连打三个补丁（migrations 006–008） |
| Zitadel | **sonyflake u64 → 十进制字符串（与本仓库完全同族）** | 字符串列（事件溯源） | HLC position | 已知痛点：sonyflake 机器号依赖 docker 网段 172.17（issue #8305）；UUIDv7 提案 PR 未合入 |

共识：① API 一律暴露不透明字符串，无一家漏出整型自增；② 内部存储按负载选型，
随机 v4 字符串是「量大众」选择（Keycloak/Ory），十进制雪花仅 Zitadel 一家大规模
使用，ULID 只用于需要时间序的辅助列；③ **租户定位 = 复合索引前置 id 列**
（Keycloak `(REALM_ID, USERNAME)`、Ory `nid`、OpenFGA `store` 前导、Zitadel
`instance_id`），无人用 id 前缀编码租户；④ 协议对象（auth_request/auth_code 类）
全部服务端生成、短命 + GC，随机 id 在此场景无代价 —— 与本仓库现状一致。

## 7. 对本仓库的落地建议

1. **维持两层 id 策略（即目标的双格式字面解）**：
   - 实体表主键：sonyflake u64 存 `BIGINT`，API 十进制字符串（「雪花 id string」）；
   - 协议对象：UUID v4 字符串（「uuid v4 string」），auth_request/auth_code 现状
     即是，保持；
   - API id 校验函数放行两种格式：`^[0-9]{1,19}$` 或 UUID v4（version nibble=4,
     variant=10）。
2. **不迁移实体主键到 CHAR(36)**（§4 机制 + §6 Keycloak/Zitadel 的教训）；
   若未来确需 uuid 实体主键，走 v7 + MariaDB 原生 `UUID` 类型并钉住
   `mariadb:11.x` 版本。
3. **软删维持 sentinel**：`deleted` 与 id 同型；唯一键继续以 `deleted` 收尾；
   不引入 `(key, deleted_at)` 唯一；评估裁剪独立 `idx_deleted`。
4. **大表分页演进**：主键单调 → 列表接口可平滑支持 keyset 游标
   （`WHERE id < last_id ORDER BY id DESC LIMIT n`），OFFSET 保留为兼容路径；
   ORDER BY 一律补 `, id` tiebreaker（当前 `created_at DESC` 不唯一，LIMIT 下
   顺序不确定）。
5. **索引纪律**：二级索引前置租户/过滤列（对齐 §6 共识③），例如
   `(account_id, deleted, created_at)`、`(category, created_at)`（audit 已是）；
   雪花 id 单调，`(account_id, id)` 即隐含时间序，可省 created_at 冗余列的场景
   视查询定。
6. **生成器运维注意**：sonyflake 机器号默认取私网 IPv4 低 16 位 —— k8s Pod 网
   需保证 /16 内唯一或用 `CheckMachineID` 校验（Zitadel 的 172.17 教训）；
   多实例同毫秒 id 只是交错而非全序，B-tree 局部性不受影响。

## 引用

- RFC 9562（UUID）：§2.1 v4 索引局部性、§5.7 v7 布局、§6.2 单调计数器、§6.11
  排序、§6.12/§8 安全、§6.13 二进制存储 — https://www.rfc-editor.org/rfc/rfc9562
- MySQL 手册：InnoDB 聚簇/二级索引 §17.6.2.1 —
  https://dev.mysql.com/doc/refman/8.0/en/innodb-index-types.html ；页结构与
  填充率 §17.6.2.2 —
  https://dev.mysql.com/doc/refman/8.0/en/innodb-physical-structure.html ；
  存储开销 §13.7 —
  https://dev.mysql.com/doc/refman/8.0/en/storage-requirements.html ；
  主键优化 §10.3.2、LIMIT 优化 §10.2.1.19、全表扫描 §10.2.1.23、
  IS NULL 优化 §10.2.1.15、CREATE INDEX/函数索引 §15.1.15
- PostgreSQL 手册 §7.6（OFFSET 代价 / keyset）—
  https://www.postgresql.org/docs/current/queries-limit.html ；§11.8 部分索引 —
  https://www.postgresql.org/docs/current/indexes-partial.html
- MariaDB 官方：GUID/UUID 性能 —
  https://mariadb.com/docs/server/ha-and-performance/optimization-and-tuning/query-optimizations/guiduuid-performance.md ；
  UUID 数据类型 —
  https://mariadb.com/docs/server/reference/data-types/string-data-types/uuid-data-type.md ；
  CREATE INDEX（无 WHERE）—
  https://mariadb.com/docs/server/reference/sql-statements/data-definition/create/create-index ；
  索引指南（生成列条件唯一）—
  https://mariadb.com/docs/server/mariadb-quickstart-guides/mariadb-indexes-guide.md ；
  生成列 —
  https://mariadb.com/docs/server/reference/sql-statements/data-definition/create/generated-columns ；
  系统版本表 —
  https://mariadb.com/docs/server/reference/sql-structure/temporal-tables/system-versioned-tables
- Percona 基准（厂商）：Store UUID optimized —
  https://www.percona.com/blog/store-uuid-optimized-way/ ；PK models in InnoDB —
  https://www.percona.com/blog/illustrating-primary-key-models-in-innodb-and-their-impact-on-disk-usage/
- MySQL 工程博客：Storing UUID values —
  https://dev.mysql.com/blog-archive/storing-uuid-values-in-mysql-tables/ ；
  MySQL 8.0 UUID support —
  https://dev.mysql.com/blog-archive/mysql-8-0-uuid-support/
- 规范/实现：twitter-archive/snowflake README + IdWorker.scala；
  sony/sonyflake README + v2 源码 — https://github.com/sony/sonyflake ；
  ulid/spec — https://github.com/ulid/spec ；segmentio/ksuid —
  https://github.com/segmentio/ksuid ；Instagram engineering（分片 id）—
  https://instagram-engineering.tumblr.com/post/10853187575/sharding-ids-at-instagram
- IAM 源码：dexidp/dex（storage.go、sql/migrate.go、sql/sql.go）；
  keycloak（UserEntity.java、KeycloakModelUtils.java、issue #30459、discussion
  #32621）；ory/kratos（identity.go、PG/MySQL DDL）；ory/hydra（client/client.go）；
  authzed/spicedb（CRDB 初始 schema）；openfga（create_store.go、PG/MySQL DDL、
  migrations 006–008）；zitadel（internal/id/sonyflake.go、issue #8305）
- 软删观点（二手佐证）：brandur.org/soft-deletion

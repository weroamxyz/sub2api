# Guard 后端

版本：1.0；更新：2026-12-12。独立叶包，仅依赖通用基础设施，不导入 `service`、`repository`，不修改计费和 usage_logs 写入路径。

## 接入与身份边界

认证中间件建立请求 Scope 并原样恢复 JSON 请求体；共享账号并发槽接入粘性租约，HTTPUpstream 装饰器在真实出站前再次校验代理、账号隔离和租约，旁路观察原始 JSON/SSE。WS 在首帧、后续轮次入站及上游帧读取处接入；原始拒绝一旦观测即设置请求级 NoReplay。显式 OpenAI refusal 不再归为空响应故障。

| 配置 | 默认 | 用途 |
| --- | --- | --- |
| `GUARD_ENABLED` | `true` | 设置 `false` 旁路 Guard；内部头仍剥离，恢复原有出站行为 |
| `GUARD_TRUSTED_API_KEY_IDS` | 空 | 可选的附加可信 APIKey ID；白名单模式下与网页白名单取并集，默认信任全部时无需配置 |
| `GUARD_HMAC_SECRET` | 服务 JWT Secret | 可使用独立、稳定的随机密钥；所有副本必须一致；轮换会改变租户键 |
| `GUARD_IDLE_TTL_SECONDS` | `1800` | 滑动空闲租约 |
| `GUARD_RECLAIM_IDLE_SECONDS` | `180` | 无输出中请求时允许压力回收的最短空闲时间 |
| `GUARD_TENANT_CAP` | `2` | 底层租约池兜底配额；运行时优先使用各平台策略的 tenant_cap |
| `GUARD_WAIT_SECONDS` | `2` | 共享请求内有界等待预算 |

网页策略的 `trust_all_api_keys` 默认 `true`，所有已认证 API Key 的非空租户头零配置识别为 T1；缺省旧 JSON 同样启用。关闭后仅信任 `trusted_api_key_ids`（正整数，保存时排序去重，默认 `[]`）或环境白名单中的 Key；其他请求剥离内部头后按原生元数据降为 T2/T3。策略持久化于既有 `guard_policies.payload`，保存后热生效，无需迁移或重启。租户 HMAC 始终包含 API Key ID 命名空间，相同用户编号跨 Key 不会串租户。

T1 的身份质量取决于接入方服务端正确覆盖租户头。接入方必须删除终端用户提供的 `X-Sub2API-*` 后，使用已认证用户 ID 生成 `X-Sub2API-Tenant-ID`；若接入方不能确保这一点，请在网页关闭全量信任并配置专用网关 Key 白名单。所有内部头在认证捕获后立即剥离，在真实 HTTP 传输处再次剥离。

T2 使用原生 device/client/session 标识或 prompt_cache_key 的命名空间 HMAC；它是弱身份，客户端可以更换，不能视为实名。T3 无法区分子租户，只降低并发、拦截具体拒绝上下文，不自动冻结整个共享 Key。任何分级均不修改共享 APIKey 状态。

## 租约与降级

账号租约以账号 ID 为全局资源，跨 APIKey 保持互斥。同租户在各平台维持一个未过期粘性账号；同平台有空闲合格候选时优先使用，压力回收只针对无 in-flight 且空闲至少 3 分钟的账号，转移时递增 epoch。过期 epoch 的释放无效。各平台独立持有账号，并按 (platform, tenant_key) 独立计算租户并发上限。

配置 Redis 时，所有租约变更由同一 Redis hash slot 中的 Lua 原子执行；Redis 故障拒绝新调度，不退化为各副本独立内存池。未提供 Redis 的单实例测试/部署使用内存实现。输出中租约不凭空超时回收，避免长流被交接；进程异常退出后遗留的 in-flight 需要运维核实该账号已无活动上游请求后，清理独立的 `guard:{leases}:accounts` 对应账号字段。不要对活动输出执行此清理。多副本生产部署需要 Redis，且应保持服务时钟同步。

## 风控处置

高置信度隐藏推理提取指令阻断单次请求。SimHash 仅统计用户文本，不纳入固定 system/developer 和工具说明；默认需同时满足 10 分钟至少 60 次、最近 1 分钟至少 30 次、模板相似比例至少 90%，才限速。合法跑批也可能命中，因此这些本地规则不自动永久停权。

Claude frontier_llm / reasoning_extraction 上游拒绝按逻辑请求去重，10 分钟至少 3 次冻结该租户 30 分钟；单次拒绝只记录、标记上下文与停止重放。其他安全拒绝也标记该轮 taint。携带被拒轮消息摘要或在存在 taint 时继续使用不透明 previous_response_id 会要求重置会话。终态账号错误独立隔离账号，不计为租户违规。

拒绝类别是提供方信号，不能单凭类别推定用户恶意；正常安全研究、模型讨论和被引用的指令可能误触。本地预检不能替代上游安全机制，也不能消除订阅代理、账号共享的服务条款风险。

## 数据与后台 API

迁移 `901_guard.sql` 独立创建五张表，触发时才写事件和脱敏证据。正常请求仅更新 5 分钟聚合计数，不保存正常 prompt/response。请求预检上限 32 MiB，原始上游响应嗅探按 8 MiB 有界缓存；超限片段不作为证据。证据预览 72 小时后不可通过 API 访问，后台每小时清理；事件元数据保留 30 天。概览正常请求计数按 5 分钟桶计算，任意非整桶时间边界的分母有至多一个桶的统计误差。

证据自动脱敏 Key、Bearer、JWT、Cookie、Token、本地用户名路径和长 base64，只保留最新用户轮有限预览、工具名称和判定摘要。证据读取独立写入管理审计。Admin API 使用 `/api/v1/admin/guard` 下的 overview、requests、events/:id、events/:id/evidence、runtime，以及 denies/:id/release、taints/:id/clear、account-quarantines/:id/release。所有处置要求原因和 expected_version，冲突返回 409；不恢复因其他原因关闭或仍有隔离记录的账号。

只允许完整管理员访问，受限管理员 Key 被拒绝。API 复用 response.Success / response.Paginated 包络。运行时隔离依赖专属 guard 表，不修改账号原有管理员状态。

## 验证

`GOTOOLCHAIN=auto go test ./internal/guard/...`；可加 `-race`。集成测试位于 repository/guard_upstream_test.go；现有 service、repository、middleware、handler、routes、Antigravity 包作为回归验证，服务器通过 `go build ./cmd/server` 编译。

## 前后端联合契约验收（2026-12-11）

统一分支使用下列路径（完整前缀 `/api/v1/admin/guard`）。前端共享客户端已解除一层成功包络，不再重复解包。

| 方法和路径 | 入参 | data 核心字段 |
| --- | --- | --- |
| GET `/overview` | start_time、end_time、granularity、platform、category、api_key_id | window、as_of、kpis、trends、top_tenants、top_categories、top_rules、runtime_summary |
| GET `/requests` | page、page_size、start_time、end_time、platform、stage、category、decision、api_key_id、tenant_key、account_id、request_id、keyword | items、total、page、page_size、pages |
| GET `/events/:id` | 路径事件 ID | event、threshold、evidence_meta、timeline |
| GET `/events/:id/evidence` | 路径事件 ID | event_id、evidence_status、expires_at、snapshot |
| GET `/runtime` | 无 | as_of、lease_mode、idle_ttl_seconds、reclaim_idle_seconds、leases、denies、taints、quarantines |
| POST `/denies/:id/release` | reason、expected_version | deny_id、status、version |
| POST `/taints/:id/clear` | reason、expected_version | taint_id、status、version |
| POST `/account-quarantines/:id/release` | reason、expected_version | quarantine_id、status、version、account_schedulable |

筛选阶段使用 `ingress/upstream/terminal/lease/egress`；处置使用 `block_request/throttle/quarantine_tenant/quarantine_account`。类别筛选包含三平台安全类别、账号终态类别与本地准入类别；趋势的八个堆叠维度将其他类别归入 `other`，两者分别维护。事件无上游账号时 account_id 为 0、名称为空；proxy_id、parent_event_id、effective_until 可为 null。过期证据 snapshot 为 null，列表和运行时无记录均为 []。复用共享分页器，空列表 pages 为 1，前端接受该值。

成功均为 HTTP 200 和 `{code:0,message:"success",data:...}`。无效查询或原因返回 400；事件不存在 404；版本冲突 409；依赖不可用 503。原因先去除首尾空白，再按 Unicode 字符校验 3–1000 字。解除隔离后的 account_schedulable 可以为 false，前端明确显示仍受其他策略约束。

`admin_contract_test.go` 通过真实 Gin 路由覆盖八个端点、全部列表筛选、空集合、过期证据、版本冲突和原因校验，并与 `testdata/admin_contract.json` 校验字段/类型形状。前端 `backendContract.spec.ts` 通过真实 Axios 共享拦截器读取同一份响应样本。若刻意调整契约，运行 `UPDATE_GUARD_CONTRACT=1 GOTOOLCHAIN=auto go test ./internal/guard -run TestAdminFrontendContract` 更新样本，并同时评审前端适配。


策略结构以 `platforms.anthropic/openai/antigravity` 分治。冻结、Taint、SimHash、拒绝计数和并发配额均按平台隔离。无法明确识别的 composite 请求延迟到真实账号选定后检查，HTTP 出站前仍执行准入检查。
旧 ROAMGUARD_* 环境变量作为 fallback；新 GUARD_* 显式值优先。旧单策略载荷仅迁入 anthropic，其他两平台初始化独立默认策略。新 schema 为 sub2api.guard.policy_pack.v1 / sub2api.guard.tuning_bundle.v1。
迁移 `902_guard_policies.sql` 保存策略，`903_guard_platform_controls.sql` 补充三平台独立开关与租约时长。Redis 改用 guard: 命名空间；在线升级前需排空旧进程的 in-flight，避免旧/新命名空间并行调度。


## 热生效旁路与平台租约时长（2026-12-11）

Policy.enabled 和各 platforms[p].enabled 缺省为 true。关闭全局或单个平台后，该范围内不进行 Guard 的正文预检、统计、冻结/Taint 检查、代理 Fail-Closed、租约/并发限额、响应嗅探和 NoReplay 阻断；非 anthropic/openai/antigravity 账号自动旁路。X-Sub2API-* 内部头始终剥离。Antigravity 仅在 Guard 开启时保持两条策略语句原文；关闭或未安装 Guard 时恢复 release 已有适配逻辑。

紧急关闭状态允许保留旧规则和阈值，重新开启前必须通过正常校验。当前实例保存后立即生效，其他实例至多五秒轮询同步；存储临时失败维持最后已知开关状态，首次启动依赖失败仍由预检拒绝。关闭不会删除历史事件、冻结和租约；已经在途的受管请求完成时正常释放票据。关闭期间的请求遵循原调度行为，不新增 Guard 租约；重新开启前应排空关闭期间启动的长流，避免将这些未跟踪请求与新租约混用。

各平台 thresholds.idle_ttl_seconds（60..86400，默认1800）与 reclaim_idle_seconds（30..idle_ttl_seconds，默认180）独立热生效。内存与 Redis Lua 使用同一平台时长，inflight>0 永不回收；最后一个请求 Release 时重新起算完整空闲保护期。runtime 返回 guard_enabled 和各平台有效 platform_enabled；租约列表的 idle_expires_at/reclaimable 使用所属平台的动态时长。

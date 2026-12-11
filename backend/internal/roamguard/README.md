# Roamguard 后端

版本：1.0；更新：2026-12-11。独立叶包，仅依赖通用基础设施，不导入 `service`、`repository`，不修改计费和 usage_logs 写入路径。

## 接入与身份边界

认证中间件建立请求 Scope 并原样恢复 JSON 请求体；共享账号并发槽接入粘性租约，HTTPUpstream 装饰器在真实出站前再次校验代理、账号隔离和租约，旁路观察原始 JSON/SSE。WS 在首帧、后续轮次入站及上游帧读取处接入；原始拒绝一旦观测即设置请求级 NoReplay。显式 OpenAI refusal 不再归为空响应故障。

| 配置 | 默认 | 用途 |
| --- | --- | --- |
| `ROAMGUARD_ENABLED` | `true` | 设置 `false` 停止策略拦截；内部头仍剥离，代理仍禁止静默直连 |
| `ROAMGUARD_TRUSTED_API_KEY_IDS` | 空 | 逗号分隔的可信内部网关 APIKey ID；只有这些 Key 的内部租户头可成为 T1 |
| `ROAMGUARD_HMAC_SECRET` | 服务 JWT Secret | 可使用独立、稳定的随机密钥；所有副本必须一致；轮换会改变租户键 |
| `ROAMGUARD_IDLE_TTL_SECONDS` | `1800` | 滑动空闲租约 |
| `ROAMGUARD_RECLAIM_IDLE_SECONDS` | `180` | 无输出中请求时允许压力回收的最短空闲时间 |
| `ROAMGUARD_TENANT_CAP` | `2` | 同租户最大输出中请求数 |
| `ROAMGUARD_WAIT_SECONDS` | `2` | 共享请求内有界等待预算 |

T1 的信任边界是专用网关 Key 和接入方服务端覆盖租户头。接入方必须删除终端用户提供的 `X-Sub2API-*` 后，使用已认证用户 ID 生成 `X-Sub2API-Tenant-ID`；仅透传终端头的接入方不得加入受信名单。所有内部头在认证捕获后立即剥离，在真实 HTTP 传输处再次剥离。

T2 使用原生 device/client/session 标识或 prompt_cache_key 的命名空间 HMAC；它是弱身份，客户端可以更换，不能视为实名。T3 无法区分子租户，只降低并发、拦截具体拒绝上下文，不自动冻结整个共享 Key。任何分级均不修改共享 APIKey 状态。

## 租约与降级

账号租约以账号 ID 为全局资源，跨 APIKey 保持互斥。同租户在各平台维持一个未过期粘性账号；同平台有空闲合格候选时优先使用，压力回收只针对无 in-flight 且空闲至少 3 分钟的账号，转移时递增 epoch。过期 epoch 的释放无效。独立平台可以分别持有账号，但共享租户并发上限。

配置 Redis 时，所有租约变更由同一 Redis hash slot 中的 Lua 原子执行；Redis 故障拒绝新调度，不退化为各副本独立内存池。未提供 Redis 的单实例测试/部署使用内存实现。输出中租约不凭空超时回收，避免长流被交接；进程异常退出后遗留的 in-flight 需要运维核实该账号已无活动上游请求后，清理独立的 `roamguard:{leases}:accounts` 对应账号字段。不要对活动输出执行此清理。多副本生产部署需要 Redis，且应保持服务时钟同步。

## 风控处置

高置信度隐藏推理提取指令阻断单次请求。SimHash 仅统计用户文本，不纳入固定 system/developer 和工具说明；默认需同时满足 10 分钟至少 60 次、最近 1 分钟至少 30 次、模板相似比例至少 90%，才限速。合法跑批也可能命中，因此这些本地规则不自动永久停权。

Claude frontier_llm / reasoning_extraction 上游拒绝按逻辑请求去重，10 分钟至少 3 次冻结该租户 30 分钟；单次拒绝只记录、标记上下文与停止重放。其他安全拒绝也标记该轮 taint。携带被拒轮消息摘要或在存在 taint 时继续使用不透明 previous_response_id 会要求重置会话。终态账号错误独立隔离账号，不计为租户违规。

拒绝类别是提供方信号，不能单凭类别推定用户恶意；正常安全研究、模型讨论和被引用的指令可能误触。本地预检不能替代上游安全机制，也不能消除订阅代理、账号共享的服务条款风险。

## 数据与后台 API

迁移 `253_roamguard.sql` 独立创建五张表，触发时才写事件和脱敏证据。正常请求仅更新 5 分钟聚合计数，不保存正常 prompt/response。请求预检上限 32 MiB，原始上游响应嗅探按 8 MiB 有界缓存；超限片段不作为证据。证据预览 72 小时后不可通过 API 访问，后台每小时清理；事件元数据保留 30 天。概览正常请求计数按 5 分钟桶计算，任意非整桶时间边界的分母有至多一个桶的统计误差。

证据自动脱敏 Key、Bearer、JWT、Cookie、Token、本地用户名路径和长 base64，只保留最新用户轮有限预览、工具名称和判定摘要。证据读取独立写入管理审计。Admin API 使用 `/api/v1/admin/roamguard` 下的 overview、requests、events/:id、events/:id/evidence、runtime，以及 denies/:id/release、taints/:id/clear、account-quarantines/:id/release。所有处置要求原因和 expected_version，冲突返回 409；不恢复因其他原因关闭或仍有隔离记录的账号。

只允许完整管理员访问，受限管理员 Key 被拒绝。API 复用 response.Success / response.Paginated 包络。运行时隔离依赖专属 guard 表，不修改账号原有管理员状态。

## 验证

`GOTOOLCHAIN=auto go test ./internal/roamguard/...`；可加 `-race`。集成测试位于 repository/roamguard_upstream_test.go；现有 service、repository、middleware、handler、routes、Antigravity 包作为回归验证，服务器通过 `go build ./cmd/server` 编译。

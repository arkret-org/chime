# 错误码处理

chime 将Station 请求和协议失败归一到 `PushErrorKind`。调用方应优先按 kind 分支，
排障仅记录状态、错误类别和脱敏请求标识。禁止持久化原始响应、凭据及设备令牌。

## 注册与网关

| Kind | 处理建议 |
| --- | --- |
| `MissingField` / `InvalidPlatform` / `InvalidPushGatewayUrl` | 本地配置错误，直接 fail-fast，提示开发或配置修复。 |
| `WebPushEndpointNotAllowed` | WebPush endpoint origin 未在 allowlist 中，更新配置后重试。 |
| `Unauthenticated` | 核对持有密钥，刷新会话授权并为本次请求重新生成 DPoP。 |
| `CapabilityDenied` | 当前 principal 或 device 没有权限，不要自动重试。 |
| `RateLimited` / `TemporarilyUnavailable` | 调用方保留同一幂等键，按 `retry_after_duration()` 返回的 `Retry-After` 等待后重试。 |
| `DuplicateConflict` | 幂等冲突；核对请求标识和冻结请求体，不自动重试。 |
| `Gone` | push token 或 registration 已失效，丢弃本地状态并重新注册。 |
| `NetworkTimeout` / `Network` | 结果可能未知。保持原意图和请求标识，限制退避次数。 |
| `InvalidHeader` / `InvalidWebPushEndpoint` / `ForbiddenPushGatewayQueryParam` | 修正配置后再发起。 |
| `SchemaViolation` / `ResponseInvalid` / `HttpStatus` | 核查协议和服务状态，禁止将未知结果当成成功。 |
| `NotFound` | 核查 Station 的路由与注册状态。 |

## 历史诊断

- `HistoricalOnly`：只作为诊断响应，不要触发新的 reducer 副作用、push
  fanout 或重试。

# 错误码处理

Chime 将 Station 请求和协议失败归一到 `PushErrorKind`。调用方应优先按 kind 分支，
排障仅记录状态、错误类别和脱敏请求标识。禁止持久化原始响应、凭据及设备令牌。

## 注册与网关

| Kind | 处理建议 |
| --- | --- |
| `MissingField` / `InvalidPlatform` / `InvalidPushGatewayUrl` | 本地配置错误，直接 fail-fast，提示开发或配置修复。 |
| `WebPushEndpointNotAllowed` | WebPush endpoint origin 未在 allowlist 中，更新配置后重试。 |
| `Unauthenticated` | 核对持有密钥，刷新会话授权并为本次请求重新生成 DPoP。 |
| `CapabilityDenied` | 当前 principal 或 device 没有权限，不要自动重试。 |
| `RateLimited` / `TemporarilyUnavailable` | 先检查 `retry_hint()`。遇到 `MalformedOrOverflow` 必须停止自动重试。只有原意图仍有效且允许重试时，才可按等待下限退避，注册复用原 `request_id`，注销复用原安装句柄。 |
| `DuplicateConflict` | 幂等冲突；核对请求标识和冻结请求体，不自动重试。 |
| `Gone` | push token 或 registration 已失效，丢弃本地状态并重新注册。 |
| `NetworkTimeout` / `Network` | 结果可能未知。保持原意图和请求标识，限制退避次数。 |
| `InvalidHeader` / `InvalidWebPushEndpoint` / `ForbiddenPushGatewayQueryParam` | 修正配置后再发起。 |
| `SchemaViolation` | 核查本地字段、归属站地址和协议约束。 |
| `ResponseInvalid` / `HttpStatus` | 核查响应状态、编码、大小及签名事件对账结果。保留请求标识，禁止将未知结果当成成功。 |
| `NotFound` | 核查 Station 的路由与注册状态。 |

## 历史诊断

- `HistoricalOnly`：只作为诊断响应，不要触发新的 reducer 副作用、push
  fanout 或重试。

# chime 中文文档

面向 inkson / host app 的常用文档：

- [集成指南](integration-guide.md)
- [错误码](error-codes.md)
- [生产检查清单](production-checklist.md)

最重要的边界：

- push wakeup 的 blind-wakeup 校验属于 SDK
  `arkret_push::blind_payload_sanitizer` 的职责，不在 chime 内。
- media token 校验走 SDK `arkret_signatures::media`，chime 不再提供包装。
- 注册和注销使用账号设备会话及逐次新签的 DPoP 证明。注册在正文中复用同一意图的 `request_id`，注销使用原 `push_registration_handle` 和签名撤销事件。网关交接由 Coland 和 Floria 独立签名验签。

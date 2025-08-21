
# discourse-wechat-silent-login-20250821-v3fix

修复内容：
1. 允许跳转到微信授权外域：`redirect_to ..., allow_other_host: true`。
2. **兼容 Discourse 3.x 邮箱表结构**：
   - 邮箱查重改为 `UserEmail` 表，不再查询 `users.email`；
   - 创建用户后显式写入 `UserEmail(primary: true)`。

日志依旧写入 `/var/www/discourse/public/wechat.txt`，并新增了 `created UserEmail ...` 或失败原因提示。

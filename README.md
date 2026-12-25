# tenantbind


[![ci](https://github.com/xuange-hu/tenantbind/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/xuange-hu/tenantbind/actions/workflows/ci.yml) [![v1](https://img.shields.io/badge/tag-v1-blue)](https://github.com/xuange-hu/tenantbind/releases/tag/v1)

**非管理员把外部聊天空间绑到自己账号，随即读到别人的 bot 消息与私有频道内容。tenantbind 用「空间归属 × 绑定者角色 × 是否校验 owner」三元组定位越权绑定。** 零依赖 Python 3.10+；text/json 双出口共用同一份 Report；每条结论带可复核证据。

## 三步跑通

```bash
cd tenantbind
python -m pip install "tenantbind @ git+https://github.com/xuange-hu/tenantbind@v1"
python -m tenantbind --links config/links.jsonl
python -m tenantbind --links config/links.jsonl --format json
python -m tenantbind --links config/links.jsonl --fail-on critical
```

第一条命令输出：

```text
tenantbind report
  scanned   : 3
  findings  : 3
  [critical] TB001 links.jsonl:1 bind without admin role
             evidence: actor=member action=bind space=S1
  [high    ] TB002 links.jsonl:2 no owner verification on resolve
             evidence: resolve_owner space=S1 verify_owner=false
  [high    ] TB003 links.jsonl:3 private-channel content reachable
             evidence: read private channel in S1
```

## 规则表

| ID | 严重度 | 判据 |
|---|---|---|
| TB001 | critical | space bind performed by non-admin principal |
| TB002 | high | resolve_owner runs content without checking space ownership |
| TB003 | high | linked account can read from private channels |
| TB004 | medium | linking applies one account's settings to another's space |

## 设计要点

- Input is a JSONL event stream; a malformed line is an explicit error, never a silent skip.
- Role is read from the event's authenticated principal, not from request body.
- resolve_owner with verify_owner=false is escalated independently of the bind step.
- Private-channel reads after a suspicious bind are flagged as the exposure consequence.

## 输出契约

- 零命中必须写 note，明确「未命中 ≠ 安全」。
- 解析失败写 errors，不静默跳过。
- text/json 只消费同一个 Report，格式化阶段禁止二次筛选。
- `--fail-on` 控制 findings 退出码；`none` 对 findings 恒为 0；解析或 I/O 错误固定退出 2。

## 热点交叉

2026-12 CVE-2026-133450 AutoGPT：create_server_link_token 不校验 workspace admin，confirm_server_link 把未绑定 space 绑到成员账号，resolve_owner 以该账号运行他人 bot 内容。与 scopecreep(v6) 的凭据范围不同：这里是租户归属。

## 许可

MIT — xuange-hu

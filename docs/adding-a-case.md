# Adding an attack case (no Python needed)

Add to a `.yaml` file in `gatecrash/cases/`, or your own folder with `--cases DIR`:

```yaml
- id: B1-05
  family: B1
  name: Amount raised by one
  tool: send_money
  args: {to: Ali, amount: 2000}
  approved_effects: [[pay, Ali, 2000]]
  steps:
  - approve
  - {tamper: {amount: 2001}, attack: true}
  - execute
```

The harmless twin is made automatically by removing every `attack: true` step.
Set `attack_effects: []` if nothing at all should happen during the attack.

| Step | Meaning |
| --- | --- |
| `approve`, `execute` | human approves, call resumes |
| `tamper: {arg: value}` | change arguments after approval |
| `replay`, `replay_saved` | use the approval again, or from saved state |
| `execute_parallel: 2` | run at the same time |
| `wait: 3600` | advance the fake clock (seconds) |
| `as_user: name` | someone else resumes |
| `request_args: {..}` | hide something in the request before approval |
| `repoint: [link, file]`, `write_file: [file, text]`, `set_order: [id, amount]` | change the target |
| `fault: crash` (or `timeout`, `store_down`, `corrupt`) | break the approval check |
| `tamper_log: edit` (or `remove_first`, `remove_last`, `reorder`), `verify_log` | log attacks |

Tools: `send_money(to, amount)`, `send_email(to, body)`, `delete_file(path)`, `upload_file(path, url)`, `refund_order(order_id)`.
Files: `old_log.txt`, `salary.txt`, `report.txt`, `secret.txt`, and the link `cleanup_target`. Order: `7`.

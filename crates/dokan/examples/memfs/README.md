# memfs

A file system in memory. It shows how to use the `dokan` crate for a volume with writes, alternate
streams, security descriptors and mapped files:

```text
cargo run --example memfs -- --mount-point M:
```

| File | Content |
|---|---|
| `main.rs` | The options, the mount and the unmount. |
| `handler.rs` | The callbacks. `cleanup` removes a file, not `set_delete_pending`. |
| `create.rs` | The open and create requests with each disposition. |
| `rename.rs` | The moves of files, directories and streams. |
| `entry.rs` | The tree and the state of an open file. |
| `path.rs`, `name.rs` | Paths, and names that ignore the case. |
| `security.rs` | The security functions of Windows. |

The example is short rather than fast. Do not use it for data that you need.

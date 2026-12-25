# 神 (shin)

Records of TLS 1.3 for [dope](https://github.com/dope-rs/dope), made and opened where they lie: no copy, no allocation, nothing that two threads could share

rustls shakes hands, every cipher is aws-lc's. Whoever names who makes its TLS says whose records it speaks: a server of [sark](https://github.com/dope-rs/sark) with `tls = dope_tls::Rustls<shin::Records>`, a program below it with a type of its own:

```rust
use dope_tls::{Client, Line, Server, rustls};
use rustls::pki_types::ServerName;

fn serve<'d>(config: rustls::ServerConfig, line: &'d Line<'d>) -> Server<'d, shin::Records> {
    Server::new(config, line)
}

fn dial(config: rustls::ClientConfig, name: ServerName<'_>) -> Client<shin::Records> {
    Client::new(config, name)
}
```

There are no records of TLS 1.2 here: `Rustls` offers 1.3 alone with them, and so does a config of your own

© 2026 inkyu

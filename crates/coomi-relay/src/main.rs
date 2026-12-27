use coomi_relay::{serve, Config};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    serve(Config::from_env()).await
}

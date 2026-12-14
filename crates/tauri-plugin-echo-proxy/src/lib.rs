use tauri::{
    Manager, Runtime,
    plugin::{Builder, TauriPlugin},
};

#[cfg(desktop)]
mod desktop;
#[cfg(mobile)]
mod mobile;
pub mod models;

#[cfg(desktop)]
use desktop::EchoProxy;
#[cfg(mobile)]
use mobile::EchoProxy;

pub use models::*;

pub trait EchoProxyExt<R: Runtime> {
    fn echo_proxy(&self) -> &EchoProxy<R>;
}

impl<R: Runtime, T: Manager<R>> EchoProxyExt<R> for T {
    fn echo_proxy(&self) -> &EchoProxy<R> {
        self.state::<EchoProxy<R>>().inner()
    }
}

pub fn init<R: Runtime>() -> TauriPlugin<R> {
    Builder::new("echo-proxy")
        .setup(|app, api| {
            #[cfg(mobile)]
            let proxy = mobile::init(app, api)?;
            #[cfg(desktop)]
            let proxy = desktop::init(app, api)?;
            app.manage(proxy);
            Ok(())
        })
        .build()
}

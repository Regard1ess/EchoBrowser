import "./styles.css";
import { EchoBrowserController } from "./app";
import { echoApi } from "./ipc";

window.addEventListener("error", (ev) => {
  const msg = ev.error?.stack || ev.message || "Unknown frontend error";
  void echoApi.clientLog("ERROR", "webview::js", String(msg));
});

window.addEventListener("unhandledrejection", (ev) => {
  const reason =
    ev.reason instanceof Error
      ? `${ev.reason.message}\n${ev.reason.stack ?? ""}`
      : String(ev.reason);
  void echoApi.clientLog("ERROR", "webview::promise", reason);
});

const root = document.getElementById("app");
if (root) {
  const controller = new EchoBrowserController(root);
  void controller.mount().catch((err: unknown) => {
    void echoApi.clientLog(
      "ERROR",
      "webview::bootstrap",
      `挂载主界面失败: ${String(err)}`
    );
  });
}

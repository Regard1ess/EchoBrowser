import { describe, expect, it } from "vitest";
import {
  EchoBrowserController,
  formatBytes,
  isLikelySitCampusUrl,
} from "./app";
import { echoApi } from "./ipc";

// Matches Pictographic / Emoji Unicode ranges to ensure zero ugly emoji icons remain
const EMOJI_REGEX = /\p{Extended_Pictographic}/u;

describe("EchoBrowser Frontend UI, Chrome Light/Dark Theme, SVG Icons & Diagnostic Logs", () => {
  it("classifies *.sit.edu.cn and private campus IPs as SIT intranet targets", () => {
    expect(isLikelySitCampusUrl("https://vpn1.sit.edu.cn/")).toBe(true);
    expect(isLikelySitCampusUrl("https://jwxt.sit.edu.cn/sso/login")).toBe(true);
    expect(isLikelySitCampusUrl("http://10.1.20.18:8080/")).toBe(true);
    expect(
      isLikelySitCampusUrl("https://github.com/sunnysab/smelly-connect")
    ).toBe(false);
    expect(isLikelySitCampusUrl("echo://newtab")).toBe(false);
  });

  it("formats traffic counters human-readably", () => {
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(2048)).toBe("2.0 KB");
    expect(formatBytes(5 * 1024 * 1024)).toBe("5.0 MB");
  });

  it("prompts user on launch to configure SIT credentials with fixed https://vpn1.sit.edu.cn and optional remember checkbox", async () => {
    document.body.innerHTML = `<div id="app"></div>`;
    const root = document.getElementById("app")!;
    const controller = new EchoBrowserController(root);
    await controller.mount();

    const loginModal = root.querySelector("#login-modal");
    expect(loginModal).not.toBeNull();
    expect(loginModal?.textContent).toContain("https://vpn1.sit.edu.cn");
    expect(loginModal?.textContent).toContain("记住账号密码");

    // Verify all icons are vector SVGs and zero emojis exist in rendered UI
    expect(root.querySelectorAll("svg.svg-icon").length).toBeGreaterThan(10);
    expect(EMOJI_REGEX.test(root.textContent ?? "")).toBe(false);

    // Fill credentials and submit
    const userInp = root.querySelector<HTMLInputElement>("#login-username")!;
    const passInp = root.querySelector<HTMLInputElement>("#login-password")!;
    userInp.value = "2210400101";
    userInp.dispatchEvent(new Event("input"));
    passInp.value = "SitSecret2026";
    passInp.dispatchEvent(new Event("input"));

    const form = root.querySelector<HTMLFormElement>("#vpn-login-form")!;
    form.dispatchEvent(new Event("submit", { cancelable: true }));

    // Wait microtask tick for login promise
    await new Promise((r) => setTimeout(r, 20));

    expect(root.querySelector("#login-modal")).toBeNull();
    expect(root.querySelector("#btn-vpn-pill")?.textContent).toContain(
      "10.251.12.34"
    );
    expect(EMOJI_REGEX.test(root.textContent ?? "")).toBe(false);
  });

  it("supports Chrome-style light and dark theme switching and diagnostic log viewing", async () => {
    localStorage.clear();
    document.body.innerHTML = `<div id="app"></div>`;
    const root = document.getElementById("app")!;
    const controller = new EchoBrowserController(root);
    await controller.mount();

    // Default resolves to light when matchMedia is false in jsdom
    expect(document.documentElement.getAttribute("data-theme")).toBe("light");

    // Click toolbar theme toggle -> switches to dark
    root.querySelector<HTMLButtonElement>("#btn-theme-toggle")?.click();
    expect(document.documentElement.getAttribute("data-theme")).toBe("dark");
    expect(localStorage.getItem("echo_browser_theme_mode")).toBe("dark");

    // Switch back to light
    root.querySelector<HTMLButtonElement>("#btn-theme-toggle")?.click();
    expect(document.documentElement.getAttribute("data-theme")).toBe("light");

    // Record a diagnostic error log and open the Logs viewer
    await echoApi.clientLog(
      "ERROR",
      "ios::wkwebview",
      "测试诊断日志条目: SOCKS5 连接超时排查"
    );

    root.querySelector<HTMLButtonElement>("#btn-logs")?.click();
    await new Promise((r) => setTimeout(r, 20));

    const logsModal = root.querySelector("#logs-modal");
    expect(logsModal).not.toBeNull();
    expect(logsModal?.textContent).toContain("echobrowser.log");
    expect(logsModal?.textContent).toContain(
      "测试诊断日志条目: SOCKS5 连接超时排查"
    );
    expect(EMOJI_REGEX.test(logsModal?.textContent ?? "")).toBe(false);
  });
});

import { describe, expect, it } from "vitest";
import {
  EchoBrowserController,
  formatBytes,
  isLikelySitCampusUrl,
} from "./app";

describe("EchoBrowser Frontend UI & Campus Intranet Routing Helpers", () => {
  it("classifies *.sit.edu.cn and private campus IPs as SIT intranet targets", () => {
    expect(isLikelySitCampusUrl("https://vpn1.sit.edu.cn/")).toBe(true);
    expect(isLikelySitCampusUrl("https://jwxt.sit.edu.cn/sso/login")).toBe(true);
    expect(isLikelySitCampusUrl("http://10.1.20.18:8080/")).toBe(true);
    expect(isLikelySitCampusUrl("https://github.com/sunnysab/smelly-connect")).toBe(false);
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
  });
});

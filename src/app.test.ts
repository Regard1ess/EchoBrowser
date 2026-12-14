import { beforeEach, describe, expect, it } from "vitest";
import {
  EchoBrowserController,
  formatBytes,
  isLikelySitCampusUrl,
  normalizeOmniboxCjkPeriod,
} from "./app";
import { echoApi, resetMockStateForTests } from "./ipc";

// Matches Pictographic / Emoji Unicode ranges to ensure zero emoji characters remain
const EMOJI_REGEX = /\p{Extended_Pictographic}/u;

describe("EchoBrowser Borderless Chrome UI, History, Terminal Hub, IME & Log Scroll", () => {
  beforeEach(() => {
    localStorage.clear();
    resetMockStateForTests("macos");
  });

  it("classifies *.sit.edu.cn, 210.35.0.0/16 CERNET campus IPs, and private campus IPs as SIT intranet targets", () => {
    expect(isLikelySitCampusUrl("https://vpn1.sit.edu.cn/")).toBe(true);
    expect(isLikelySitCampusUrl("https://jwxt.sit.edu.cn/sso/login")).toBe(true);
    expect(isLikelySitCampusUrl("https://210.35.66.210/jwglxt")).toBe(true);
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

  it("renders trimmed SIT subtitle, exact 4 campus bookmarks, and macOS traffic-light spacer", async () => {
    document.body.innerHTML = `<div id="app"></div>`;
    const root = document.getElementById("app")!;
    const controller = new EchoBrowserController(root);
    await controller.mount();

    // Dismiss initial login modal to inspect New Tab Page
    root.querySelector<HTMLButtonElement>("#btn-login-skip")?.click();

    const subtitle = root.querySelector(".ntp-subtitle")?.textContent?.trim();
    expect(subtitle).toBe("上海应用技术大学校园内网浏览器");
    expect(subtitle).not.toContain("内置智能分流");

    const tileTitles = Array.from(
      root.querySelectorAll(".ntp-tile .ntp-tile-title")
    ).map((el) => el.textContent?.trim());
    expect(tileTitles).toEqual([
      "OA 系统",
      "教务系统",
      "学工系统",
      "图书馆",
    ]);

    // macOS borderless chrome: traffic light spacer on left, no Windows caption buttons
    expect(root.querySelector(".macos-traffic-spacer")).not.toBeNull();
    expect(root.querySelector(".win-caption-controls")).toBeNull();

    // No standalone outer theme toggle button on toolbar
    expect(root.querySelector("#btn-theme-toggle")).toBeNull();
    expect(EMOJI_REGEX.test(root.textContent ?? "")).toBe(false);
  });

  it("renders Windows borderless Chrome caption controls on Windows platform", async () => {
    resetMockStateForTests("windows");
    document.body.innerHTML = `<div id="app"></div>`;
    const root = document.getElementById("app")!;
    const controller = new EchoBrowserController(root);
    await controller.mount();

    expect(root.querySelector(".macos-traffic-spacer")).toBeNull();
    expect(root.querySelector(".win-caption-controls")).not.toBeNull();
    const maxBtn = root.querySelector<HTMLButtonElement>("#btn-win-max");
    expect(maxBtn).not.toBeNull();
    expect(maxBtn?.title).toBe("最大化");

    maxBtn?.click();
    await new Promise((r) => setTimeout(r, 15));
    expect(maxBtn?.title).toBe("向下还原");
  });

  it("places theme toggle & browsing history in three-dots menu and consolidates VPN settings + logs into terminal icon", async () => {
    document.body.innerHTML = `<div id="app"></div>`;
    const root = document.getElementById("app")!;
    const controller = new EchoBrowserController(root);
    await controller.mount();

    // Login first
    const userInp = root.querySelector<HTMLInputElement>("#login-username")!;
    const passInp = root.querySelector<HTMLInputElement>("#login-password")!;
    userInp.value = "2210400101";
    userInp.dispatchEvent(new Event("input"));
    passInp.value = "SitSecret2026";
    passInp.dispatchEvent(new Event("input"));
    root
      .querySelector<HTMLFormElement>("#vpn-login-form")!
      .dispatchEvent(new Event("submit", { cancelable: true }));
    await new Promise((r) => setTimeout(r, 20));

    // Navigate to jwxt.sit.edu.cn so history records a campus visit
    root
      .querySelector<HTMLButtonElement>(
        '.bookmark-chip[data-open-url="https://jwxt.sit.edu.cn"]'
      )
      ?.click();
    await new Promise((r) => setTimeout(r, 20));

    // Open Three-Dots Menu -> verify theme switcher & browsing history, and NO legacy items
    root.querySelector<HTMLButtonElement>("#btn-more")?.click();
    await new Promise((r) => setTimeout(r, 20));

    const moreModal = root.querySelector("#more-modal");
    expect(moreModal).not.toBeNull();
    expect(moreModal?.textContent).toContain("深浅外观");
    expect(moreModal?.textContent).toContain("历史记录");
    expect(moreModal?.textContent).toContain("教务系统");
    expect(moreModal?.textContent).toContain("https://jwxt.sit.edu.cn");
    expect(moreModal?.textContent).not.toContain("代理隔离");
    expect(moreModal?.textContent).not.toContain("流量分流策略");
    expect(moreModal?.textContent).not.toContain("故障排查与运行日志");

    // Switch theme inside Three-Dots Menu
    moreModal
      ?.querySelector<HTMLButtonElement>('[data-set-theme="dark"]')
      ?.click();
    expect(document.documentElement.getAttribute("data-theme")).toBe("dark");
    expect(localStorage.getItem("echo_browser_theme_mode")).toBe("dark");

    // Clear history inside Three-Dots Menu
    root.querySelector<HTMLButtonElement>("#btn-history-clear")?.click();
    await new Promise((r) => setTimeout(r, 15));
    expect(root.querySelector("#history-list-box")?.textContent).toContain(
      "暂无浏览历史记录"
    );

    // Open Terminal Hub -> verify VPN connection settings & logs tabs without removed rows
    root.querySelector<HTMLButtonElement>("#btn-terminal")?.click();
    const termModal = root.querySelector("#terminal-modal");
    expect(termModal).not.toBeNull();
    expect(termModal?.textContent).not.toContain("https://vpn1.sit.edu.cn");
    expect(termModal?.textContent).toContain("当前连接状态");
    expect(termModal?.textContent).toContain("流量统计");
    expect(termModal?.textContent).toContain("账号密码设置");
    expect(termModal?.textContent).not.toContain("代理隔离");
    expect(termModal?.textContent).not.toContain("流量分流策略");
    expect(termModal?.textContent).not.toContain("故障排查与运行日志");
    expect(EMOJI_REGEX.test(termModal?.textContent ?? "")).toBe(false);
  });

  it("preserves diagnostic log console scroll position on refresh instead of resetting to line 1", async () => {
    document.body.innerHTML = `<div id="app"></div>`;
    const root = document.getElementById("app")!;
    const controller = new EchoBrowserController(root);
    await controller.mount();

    root.querySelector<HTMLButtonElement>("#btn-login-skip")?.click();

    for (let i = 1; i <= 25; i++) {
      await echoApi.clientLog(
        "INFO",
        "echo_core::proxy",
        `第 ${i} 行内网分流诊断日志 jwxt.sit.edu.cn -> 210.35.66.210`
      );
    }

    // Open Terminal Hub and switch to Diagnostic Logs pane
    root.querySelector<HTMLButtonElement>("#btn-terminal")?.click();
    root
      .querySelector<HTMLButtonElement>('[data-terminal-pane="logs"]')
      ?.click();
    await new Promise((r) => setTimeout(r, 20));

    const logBox = root.querySelector<HTMLElement>("#log-console-box")!;
    expect(logBox).not.toBeNull();

    // Simulate scrollable metrics in jsdom and user scrolling up to a specific line (scrollTop = 185)
    Object.defineProperty(logBox, "scrollHeight", {
      configurable: true,
      get: () => 960,
    });
    Object.defineProperty(logBox, "clientHeight", {
      configurable: true,
      get: () => 320,
    });
    logBox.scrollTop = 185;
    logBox.dispatchEvent(new Event("scroll"));

    // Click Refresh button -> DOM node and exact scrollTop (185) must be preserved!
    root.querySelector<HTMLButtonElement>("#btn-logs-refresh")?.click();
    await new Promise((r) => setTimeout(r, 20));

    const logBoxAfter = root.querySelector<HTMLElement>("#log-console-box")!;
    expect(logBoxAfter).toBe(logBox);
    expect(logBoxAfter.scrollTop).toBe(185);
  });

  it("guards Chinese IME composition without destroying input DOM nodes or duplicating characters", async () => {
    document.body.innerHTML = `<div id="app"></div>`;
    const root = document.getElementById("app")!;
    const controller = new EchoBrowserController(root);
    await controller.mount();

    root.querySelector<HTMLButtonElement>("#btn-login-skip")?.click();
    root.querySelector<HTMLButtonElement>("#btn-terminal")?.click();
    root
      .querySelector<HTMLButtonElement>('[data-terminal-pane="logs"]')
      ?.click();
    await new Promise((r) => setTimeout(r, 20));

    const kwInput = root.querySelector<HTMLInputElement>("#log-keyword-input")!;
    expect(kwInput).not.toBeNull();

    // Simulate Pinyin IME composition sequence: s -> sh -> shang -> 上海
    kwInput.dispatchEvent(new CompositionEvent("compositionstart"));
    kwInput.value = "sh";
    kwInput.dispatchEvent(
      new InputEvent("input", { bubbles: true, isComposing: true })
    );
    kwInput.value = "shang";
    kwInput.dispatchEvent(
      new InputEvent("input", { bubbles: true, isComposing: true })
    );

    // Input node must remain the exact same DOM instance throughout composition
    expect(root.querySelector("#log-keyword-input")).toBe(kwInput);

    kwInput.value = "上海";
    kwInput.dispatchEvent(
      new CompositionEvent("compositionend", { bubbles: true, data: "上海" })
    );

    expect(root.querySelector("#log-keyword-input")).toBe(kwInput);
    expect(kwInput.value).toBe("上海");
  });

  it("supports macOS keyboard shortcuts Cmd+T, Cmd+W, Cmd+Y, Cmd+J", async () => {
    resetMockStateForTests("macos");
    document.body.innerHTML = `<div id="app"></div>`;
    const root = document.getElementById("app")!;
    const controller = new EchoBrowserController(root);
    await controller.mount();

    root.querySelector<HTMLButtonElement>("#btn-login-skip")?.click();
    expect(root.querySelectorAll(".tab-item").length).toBe(1);

    // Cmd+T -> new tab
    window.dispatchEvent(
      new KeyboardEvent("keydown", { key: "t", metaKey: true, cancelable: true })
    );
    await new Promise((r) => setTimeout(r, 20));
    expect(root.querySelectorAll(".tab-item").length).toBe(2);

    // Cmd+W -> close current tab (not entire app)
    window.dispatchEvent(
      new KeyboardEvent("keydown", { key: "w", metaKey: true, cancelable: true })
    );
    await new Promise((r) => setTimeout(r, 20));
    expect(root.querySelectorAll(".tab-item").length).toBe(1);

    // Cmd+Y -> open history menu
    window.dispatchEvent(
      new KeyboardEvent("keydown", { key: "y", metaKey: true, cancelable: true })
    );
    await new Promise((r) => setTimeout(r, 20));
    expect(root.querySelector("#more-modal")).not.toBeNull();
    expect(root.querySelector("#more-modal")?.textContent).toContain("历史记录");

    // Cmd+J -> open downloads modal
    window.dispatchEvent(
      new KeyboardEvent("keydown", { key: "j", metaKey: true, cancelable: true })
    );
    await new Promise((r) => setTimeout(r, 20));
    expect(root.querySelector("#downloads-modal")).not.toBeNull();
  });

  it("supports Windows keyboard shortcuts Ctrl+T, Ctrl+W, Ctrl+H, Ctrl+J", async () => {
    resetMockStateForTests("windows");
    document.body.innerHTML = `<div id="app"></div>`;
    const root = document.getElementById("app")!;
    const controller = new EchoBrowserController(root);
    await controller.mount();

    root.querySelector<HTMLButtonElement>("#btn-login-skip")?.click();
    expect(root.querySelectorAll(".tab-item").length).toBe(1);

    // Ctrl+T -> new tab
    window.dispatchEvent(
      new KeyboardEvent("keydown", { key: "t", ctrlKey: true, cancelable: true })
    );
    await new Promise((r) => setTimeout(r, 20));
    expect(root.querySelectorAll(".tab-item").length).toBe(2);

    // Ctrl+W -> close current tab
    window.dispatchEvent(
      new KeyboardEvent("keydown", { key: "w", ctrlKey: true, cancelable: true })
    );
    await new Promise((r) => setTimeout(r, 20));
    expect(root.querySelectorAll(".tab-item").length).toBe(1);

    // Ctrl+H -> open history menu
    window.dispatchEvent(
      new KeyboardEvent("keydown", { key: "h", ctrlKey: true, cancelable: true })
    );
    await new Promise((r) => setTimeout(r, 20));
    expect(root.querySelector("#more-modal")).not.toBeNull();
    expect(root.querySelector("#more-modal")?.textContent).toContain("历史记录");

    // Ctrl+J -> open downloads modal
    window.dispatchEvent(
      new KeyboardEvent("keydown", { key: "j", ctrlKey: true, cancelable: true })
    );
    await new Promise((r) => setTimeout(r, 20));
    expect(root.querySelector("#downloads-modal")).not.toBeNull();
  });

  it("converts CJK period 。 to . in omnibox when input is URL format", async () => {
    expect(normalizeOmniboxCjkPeriod("jwxt。sit。edu。cn")).toBe(
      "jwxt.sit.edu.cn"
    );
    expect(normalizeOmniboxCjkPeriod("10。1。20。15:8080/login")).toBe(
      "10.1.20.15:8080/login"
    );
    expect(normalizeOmniboxCjkPeriod("https://jwxt。sit。edu。cn/jwglxt")).toBe(
      "https://jwxt.sit.edu.cn/jwglxt"
    );
    expect(normalizeOmniboxCjkPeriod("应技大选课时间。")).toBe(
      "应技大选课时间。"
    );

    document.body.innerHTML = `<div id="app"></div>`;
    const root = document.getElementById("app")!;
    const controller = new EchoBrowserController(root);
    await controller.mount();
    root.querySelector<HTMLButtonElement>("#btn-login-skip")?.click();

    const omnibox = root.querySelector<HTMLInputElement>("#omnibox-input")!;
    omnibox.value = "jwxt。sit。edu。cn";
    omnibox.dispatchEvent(new InputEvent("input", { bubbles: true }));
    expect(omnibox.value).toBe("jwxt.sit.edu.cn");
  });

  it("animates terminal modal zoom-in/zoom-out on pane switch, keeps login modal closable, and hides IP in connected status", async () => {
    document.body.innerHTML = `<div id="app"></div>`;
    const root = document.getElementById("app")!;
    const controller = new EchoBrowserController(root);
    await controller.mount();

    // Initial login modal: title "校园网连接配置", autoConnect checked by default, no VPN 服务端 / 终端与日志
    const initialLoginModal = root.querySelector("#login-modal");
    expect(initialLoginModal?.textContent).toContain("校园网连接配置");
    expect(initialLoginModal?.textContent).not.toContain("VPN 服务端");
    expect(initialLoginModal?.textContent).not.toContain("终端与日志");
    expect(
      initialLoginModal?.querySelector<HTMLInputElement>("#login-autoconnect")?.checked
    ).toBe(true);

    // Login in mock mode -> becomes connected
    const userInput = root.querySelector<HTMLInputElement>("#login-username")!;
    const pwdInput = root.querySelector<HTMLInputElement>("#login-password")!;
    userInput.value = "2110400101";
    pwdInput.value = "secret";
    root
      .querySelector<HTMLFormElement>("#vpn-login-form")
      ?.dispatchEvent(new Event("submit", { cancelable: true }));
    await new Promise((r) => setTimeout(r, 20));

    // Connected status pill shows "已连接校园 VPN" without IP address
    const vpnPill = root.querySelector("#btn-vpn-pill");
    expect(vpnPill?.textContent).toContain("已连接校园 VPN");
    expect(vpnPill?.textContent).not.toContain("10.251.12.34");

    // Open terminal hub -> connection pane shows only status & traffic (no VPN 服务端), switch logs (zoom-in) -> connection (zoom-out)
    root.querySelector<HTMLButtonElement>("#btn-terminal")?.click();
    const connPane = root.querySelector("#terminal-pane-connection");
    expect(connPane?.textContent).toContain("当前连接状态");
    expect(connPane?.textContent).toContain("流量统计");
    expect(connPane?.textContent).not.toContain("VPN 服务端");
    expect(connPane?.textContent).not.toContain("本地回环代理端口");

    root
      .querySelector<HTMLButtonElement>('[data-terminal-pane="logs"]')
      ?.click();
    expect(
      root.querySelector("#terminal-modal .modal-card")?.classList.contains("pane-zoom-in")
    ).toBe(true);

    root
      .querySelector<HTMLButtonElement>('[data-terminal-pane="connection"]')
      ?.click();
    expect(
      root.querySelector("#terminal-modal .modal-card")?.classList.contains("pane-zoom-out")
    ).toBe(true);

    // Open "账号密码设置" -> login modal has close button and no VPN 服务端 label
    root.querySelector<HTMLButtonElement>("#btn-open-login-panel")?.click();
    const loginModal = root.querySelector("#login-modal");
    expect(loginModal).not.toBeNull();
    expect(loginModal?.querySelector("#btn-close-overlay")).not.toBeNull();
    expect(loginModal?.textContent).toContain("校园网连接配置");
    expect(loginModal?.textContent).not.toContain("VPN 服务端");
    loginModal?.querySelector<HTMLButtonElement>("#btn-close-overlay")?.click();
    expect(root.querySelector("#login-modal")).toBeNull();
  });

  it("supports right-clicking bookmarks to edit title/URL or delete, and right-clicking downloads to copy source URL with progress", async () => {
    document.body.innerHTML = `<div id="app"></div>`;
    const root = document.getElementById("app")!;
    const controller = new EchoBrowserController(root);
    await controller.mount();
    root.querySelector<HTMLButtonElement>("#btn-login-skip")?.click();

    // Right-click first bookmark -> Edit title & URL
    const firstChip = root.querySelector<HTMLElement>(
      ".bookmark-chip[data-open-url]"
    )!;
    expect(firstChip).not.toBeNull();
    firstChip.dispatchEvent(
      new MouseEvent("contextmenu", { bubbles: true, cancelable: true, clientX: 40, clientY: 80 })
    );
    expect(root.querySelector("#bookmark-context-menu")).not.toBeNull();

    root.querySelector<HTMLButtonElement>("#ctx-bookmark-edit")?.click();
    const editModal = root.querySelector("#edit-bookmark-modal");
    expect(editModal).not.toBeNull();

    const titleInput = root.querySelector<HTMLInputElement>("#edit-bookmark-title")!;
    const urlInput = root.querySelector<HTMLInputElement>("#edit-bookmark-url")!;
    titleInput.value = "自定义教务";
    urlInput.value = "https://jwxt.sit.edu.cn/custom";
    root
      .querySelector<HTMLFormElement>("#edit-bookmark-form")
      ?.dispatchEvent(new Event("submit", { cancelable: true }));
    await new Promise((r) => setTimeout(r, 20));

    expect(
      root.querySelector('.bookmark-chip[data-open-url="https://jwxt.sit.edu.cn/custom"]')?.textContent
    ).toContain("自定义教务");

    // Right-click the edited bookmark -> Delete
    root
      .querySelector<HTMLElement>(
        '.bookmark-chip[data-open-url="https://jwxt.sit.edu.cn/custom"]'
      )
      ?.dispatchEvent(
        new MouseEvent("contextmenu", { bubbles: true, cancelable: true, clientX: 50, clientY: 80 })
      );
    root.querySelector<HTMLButtonElement>("#ctx-bookmark-delete")?.click();
    await new Promise((r) => setTimeout(r, 20));
    expect(
      root.querySelector('.bookmark-chip[data-open-url="https://jwxt.sit.edu.cn/custom"]')
    ).toBeNull();

    // Downloads modal shows progress bar & source URL (not save_path) and copies URL on right-click
    (controller as unknown as { downloads: unknown[] }).downloads = [
      {
        id: "dl-1",
        url: "https://jwxt.sit.edu.cn/files/schedule.pdf",
        file_name: "schedule.pdf",
        save_path: "/Users/test/Downloads/schedule.pdf",
        status: "downloading",
        started_at_ms: Date.now(),
        downloaded_bytes: 524288,
        progress: null,
      },
    ];
    root.querySelector<HTMLButtonElement>("#btn-downloads")?.click();
    const dlModal = root.querySelector("#downloads-modal")!;
    expect(dlModal).not.toBeNull();
    expect(dlModal.textContent).toContain("https://jwxt.sit.edu.cn/files/schedule.pdf");
    expect(dlModal.textContent).not.toContain("/Users/test/Downloads/schedule.pdf");
    expect(dlModal.textContent).toContain("下载中");
    expect(dlModal.querySelector(".download-progress-track")).not.toBeNull();

    const dlRow = dlModal.querySelector<HTMLElement>(".download-item-row")!;
    dlRow.dispatchEvent(
      new MouseEvent("contextmenu", { bubbles: true, cancelable: true, clientX: 100, clientY: 160 })
    );
    expect(root.querySelector("#download-context-menu")).not.toBeNull();
    root.querySelector<HTMLButtonElement>("#ctx-download-copy-url")?.click();
    await new Promise((r) => setTimeout(r, 20));
    expect(root.querySelector("#download-copy-notice")?.textContent).toContain("已复制下载来源地址");
  });
});

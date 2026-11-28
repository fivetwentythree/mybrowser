<p align="center">
  <img src="assets/icon.png" width="96" height="96" alt="MyBrowser icon">
</p>

<h1 align="center">MyBrowser</h1>

<p align="center">
  Let any AI assistant browse the web using your real browser — privately, safely, and without getting blocked like a bot.
</p>

---

## Why MyBrowser?

Most browser tools open a stripped-down, robotic browser that websites immediately recognize and block. You also have to sign in to every site all over again.

**MyBrowser works inside the browser you already use** (Chrome, Arc, Brave, Edge, or Firefox):

- **Works with any AI assistant** — connect it to Claude, Codex, Cursor, OpenCode, or any tool that can run commands.
- **Feels natural to websites** — uses your real browser and moves the mouse, types, and scrolls like a person.
- **Keep your logins** — your existing sessions stay right where they are.
- **You stay in control** — watch tabs live, pause or take back a tab with one click, and step in whenever a site asks for a password, security code, or payment.
- **Private and safe by default** — runs on your own computer, protects sensitive browser settings, encrypts remote connections, and never phones home for updates.

---

## Quick Start

### 1. Download or build

**Option A — Download a ready-to-run release** from the [Releases page](https://github.com/fivetwentythree/mybrowser/releases):
- Unzip `mybrowser-macos-arm64.tar.gz` and move `mybrowser` onto your `PATH` (for example `/usr/local/bin/mybrowser`).
- Unzip `mybrowser-extension.zip`.

**Option B — Build from source** (needs [Bun](https://bun.sh) and [Rust](https://rustup.rs)):
```sh
bun install && bun run build
cd rust && cargo build --release
```
Your app will be at `rust/target/release/mybrowser`, and your extension folder at `dist/`.

### 2. Add the browser extension

1. Open `chrome://extensions` in Chrome, Brave, Arc, or Edge.
2. Turn on **Developer mode** (top right).
3. Click **Load unpacked** and pick the unzipped extension folder (or `dist/`).

*(Using Firefox? Run `mybrowser firefox` instead — no extension needed.)*

### 3. Connect your browser

```sh
mybrowser pair
```

Open the **MyBrowser** extension's **Options** page, enter the 8-character code, and click **Connect**. You only need to do this once.

### 4. Connect your AI assistant

Print a ready-to-paste setup block for your AI tool:

```sh
mybrowser mcp-config
```

Or print a short plain-text guide for any assistant that runs terminal commands:

```sh
mybrowser skill --mode cli
```

---

## Everyday Commands

You (or your AI assistant) can also control tabs directly from the terminal:

```sh
mybrowser navigate https://example.com   # open a web page
mybrowser snapshot --tab 1               # read what is on the page
mybrowser click e12 --tab 1              # click a button or link
mybrowser fill e5 "hello" --tab 1        # type into a box
mybrowser screenshot --tab 1             # take a picture of the page
mybrowser tabs                           # list open assistant tabs
```

---

## Safety & Controls

- **One-click stop**: Click the MyBrowser toolbar icon on any tab to stop an assistant immediately or take the tab back.
- **Read-only tabs**: Open a tab in read-only mode so an assistant can only look at the page and can never click, type, or change anything.
- **Site limits**: Block specific websites everywhere with `MYBROWSER_DENIED_ORIGINS="bank.com,mail.google.com"`, or limit a tab to a single site.
- **Protected browser data**: Assistants can never close your browser, wipe your cookies, read password-manager popups, or upload MyBrowser's private files.
- **Encrypted remote use**: Want an assistant on another computer to use your laptop's browser? Bind to your private network address with `mybrowser set hostname <your-ip>` and pair once — everything sent after pairing is encrypted.

---

## License

[MIT](LICENSE)

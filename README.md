<p align="center">
  <img src="assets/icon.png" width="96" height="96" alt="MyBrowser icon">
</p>

<h1 align="center">MyBrowser</h1>

<p align="center">
  Let any AI assistant browse the web using your real browser — privately, safely, and without getting blocked like a bot.
</p>

---

## Easiest Way: Tell Your AI Assistant to Install It

Just copy and paste this message to Claude, Codex, Cursor, OpenCode, or any AI assistant you use:

> **Install MyBrowser for me by running:**
> `curl -fsSL https://raw.githubusercontent.com/fivetwentythree/mybrowser/main/install.sh | sh`

*(Using Firefox? Add `-- --firefox` at the end — zero extra clicks needed.)*

**What happens automatically:**
1. Downloads and installs MyBrowser on your computer.
2. Connects it to your AI assistant automatically.
3. Pre-pairs the browser extension so you never have to type a pairing code.
4. Copies the extension folder path to your clipboard and opens your browser's extensions page.

**The only thing you do (Chrome, Brave, Arc, or Edge):**
1. Turn on **Developer mode** (top right of the extensions page).
2. Click **Load unpacked**, paste the folder path already on your clipboard, and press Enter.

That's it — MyBrowser connects on its own right away.

---

## Why MyBrowser?

Most browser tools open a stripped-down, robotic browser that websites immediately spot and block. You also have to sign in to every site all over again.

**MyBrowser works inside the browser you already use** (Chrome, Arc, Brave, Edge, or Firefox):

- **Works with any AI assistant** — Claude, Codex, Cursor, OpenCode, VS Code, Windsurf, Gemini, or any tool that can run commands.
- **Feels natural to websites** — uses your real browser and moves the mouse, types, and scrolls like a person.
- **Keep your logins** — your existing signed-in sessions stay right where they are.
- **You stay in control** — watch tabs live, pause or take back any tab with one click, and step in whenever a site asks for a password, security code, or payment.
- **Private and safe by default** — runs locally on your computer, protects sensitive browser settings, encrypts remote connections, and never phones home for updates.

---

## Everyday Commands

You (or your AI assistant) can also drive tabs straight from the terminal:

```sh
mybrowser navigate https://example.com   # open a web page
mybrowser snapshot --tab 1               # read what is on the page
mybrowser click e12 --tab 1              # click a button or link
mybrowser fill e5 "hello" --tab 1        # type into a box
mybrowser screenshot --tab 1             # take a picture of the page
mybrowser tabs                           # list open assistant tabs
```

Need a setup block or guide for another AI tool?
```sh
mybrowser mcp-config        # prints a ready-to-paste setup block
mybrowser skill --mode cli  # prints a plain-text guide for terminal assistants
```

---

## Safety & Controls

- **One-click stop**: Click the MyBrowser toolbar icon on any tab to stop an assistant immediately or take the tab back.
- **Read-only tabs**: Open a tab in read-only mode so an assistant can only look at the page and can never click, type, or change anything.
- **Site limits**: Block specific websites everywhere with `MYBROWSER_DENIED_ORIGINS="bank.com,mail.google.com"`, or limit a tab to one site.
- **Protected browser data**: Assistants can never close your browser, wipe your cookies, read password-manager popups, or upload MyBrowser's private files.
- **Encrypted remote use**: Want an assistant on another computer to use your laptop's browser? Bind to your private network address with `mybrowser set hostname <your-ip>` and pair once — everything sent after pairing is encrypted.

---

## Uninstall

```sh
mybrowser uninstall
```

## License

[MIT](LICENSE)

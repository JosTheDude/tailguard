# Changelog

## 0.5.0-beta.1 - Unreleased

- Choose your tools. Setup starts with the ones you use, and the panel and Settings show only those. Change them in Settings > Tools.
- Beta: Cloudflare WARP, in WireGuard's place. Cloudflare may refuse to sign up apps other than its own, so you can also import a WARP profile.
- Beta: OpenVPN, next to everything else, with passwords, codes and web sign-in. Only tested against a stand-in server so far.
- **Connected** now means that everything you turned on works, not that both WireGuard and Tailscale are on.
- Usage statistics: Tailguard's version, your macOS version and the tools you chose, at most once a day and without an ID. They are on by default, you see them before anything is sent, and Settings > General turns them off.

## 0.4.0 - 2026-12-30

Everything from the betas below. What's new since 0.3.1:

- Log in to several tailnets and switch between them, including ones on your own server, such as Headscale.
- Exit nodes: send public traffic through a device in your tailnet instead of WireGuard. Privacy mode covers it too.
- Cisco is now part of **Special**, and servers without web sign-in work, with a password and any code they ask for.
- Beta: using several tailnets at the same time. It is off by default.
- Beta: GlobalProtect and Fortinet SSL VPNs. Only tested against stand-in servers so far.
- A setup window for new users, and tidier Settings.
- Tailguard tells you when a new version is out.
- Privacy mode holds when another app turns the Mac's packet filter off or the settings file is damaged.

## 0.4.0-beta.4 - 2026-12-29

- Tailguard can tell you about new betas too, with **Get beta updates** in Settings > General. It starts on if you use a beta.
- **How to Update** shows the command for how you installed Tailguard.

## 0.4.0-beta.3 - 2026-12-29

- A setup window walks new users through installing the helper, quitting other VPN apps and picking what to use first. It opens by itself the first time, and from Settings > General.
- Settings has clearer icons, shows the current state at the top and has a Credits page.
- Security: a VPN server you sign in to on the web could read files from your Mac. Tailguard no longer loads anything a server's reply points to.
- Privacy mode keeps blocking when another app turns the Mac's packet filter off. Tailguard also checks it every minute.
- An exit node, and devices in your other tailnets, stay reachable while Tailscale is slow to answer.
- A damaged settings file is kept instead of overwritten, and privacy mode stays on if it was.
- Servers that send enough routes to carry most of your traffic are refused, however they split them up.
- WireGuard gets time to reconnect after a long sleep, refreshes are much faster, and a Tailscale that keeps crashing is restarted less and less often.
- The session cookie of a web sign-in is deleted once it is used.

## 0.4.0-beta.2 - 2026-12-29

- Cisco is now part of **Special**, in the menu bar panel and in Settings. Your server, presets and saved logins carry over.
- Beta: GlobalProtect and Fortinet SSL VPNs, with a password, one-time codes or web sign-in. Only tested against stand-in servers so far.
- Cisco servers without web sign-in now work, with a password and any code they ask for.

## 0.4.0-beta.1 - 2026-12-29

- You can log in to several tailnets and switch between them from the menu bar panel. Manage them in Settings > Tailscale.
- Beta: use several tailnets at the same time. It is off by default, in Settings > Tailscale.
- Exit nodes: send public traffic through a device in your tailnet instead of WireGuard. Privacy mode covers it too.
- Tailnets on a custom server, such as your own Headscale, work too. Diagnostics hide their names, as they do for Tailscale's.
- Tailguard tells you when a new version is out, in the menu bar panel and in Settings > General. It asks GitHub at most once a day and installs nothing. You can turn it off.

## 0.3.1 - 2026-12-29

- Security: a Cisco server you sign in to could read files from your Mac. Tailguard no longer loads anything a server's reply points to.

## 0.3.0 - 2026-12-29

- Cisco can stay signed in when you turn it off, so turning it back on skips the sign-in and any second step. It is off by default, in Settings > Cisco.
- Fixed the Settings window sliding up under its title bar whenever it had an error to show, which also hid the error.
- Quitting now logs a Cisco session off before WireGuard goes down, so the server hears about it.

## 0.2.0 - 2026-12-28

- WireGuard now works with any provider or your own server, not just Windscribe, including configs that only cover some networks.
- Added Cisco VPNs (AnyConnect) with web sign-in, alongside the other two. List your own servers as presets, and optionally keep a login in the Keychain.
- Settings moved to their own window, with your profiles, Cisco presets and the old Diagnostics menu. Opening Tailguard while it is running shows it. Deleting a profile now asks first.
- The device list is folded until you open it.
- Your public IP is now looked up at Cloudflare instead of Windscribe.
- Existing profiles, settings and the Tailscale login carry over.

## 0.1.3 - 2026-12-27

- Fixed Update Helper… failing with "Bootstrap failed: 5" and leaving the helper stopped.
- Added Update Helper… to the Diagnostics menu. It says so when there is nothing to update.
- Added Reinstall Helper…, shown whenever the helper is not responding. It keeps your profiles and login.

## 0.1.2 - 2026-12-27

- Fixed Log In… doing nothing when Tailscale already had a login link ready, such as after a fresh helper install.
- Uninstall Helper… now warns that it deletes your imported profiles and logs you out of Tailscale.

## 0.1.1 - 2026-12-27

- Fixed the menu bar window sometimes staying at an old size, with empty space around its content.
- The device list grows to fit up to 12 devices, and its scroll bar no longer covers the copy buttons.

## 0.1.0 - 2026-12-26

- First version: Windscribe over WireGuard and Tailscale side by side, privacy mode, profiles, diagnostics and clean uninstall.

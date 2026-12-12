# 🚨 Frostpunk Multiplayer — Steam P2P Community Test 🚨

Frostpunk Multiplayer lets each player run an independent city in the same
session. The host chooses the map, scenario and difficulty; the client receives
the same launch settings automatically.

## Quick start

1. Install Frostpunk 1.6.1 or 1.6.2 and Steam. Each player needs their own
   Steam account and game installation.
2. Extract the release folder and keep every included file together.
3. Set Frostpunk to **Windowed** display mode, not Fullscreen. The custom
   TRADE and CHAT/SAVE overlay does not work in Fullscreen.
4. Run `FrostpunkMultiplayerLauncher.exe` for each player. Sandboxie and a
   second game instance on one PC are not needed for normal play.
5. In Frostpunk, open **Multiplayer → Steam**.
6. Enter the other player's 17-digit SteamID64 on both sides and click
   **Connect**. The first click determines the host.
7. The host selects **Endless** or **Story Scenario**, chooses a map and sets
   the difficulty. The client starts the same selection automatically.

## Direct connection over a local network

1. Both players open **Multiplayer → Local Network**.
2. The host clicks **HOST** and keeps the default port (27020), unless both
   players agree to use another port.
3. The host finds their private IPv4 address (for example, with
   `ipconfig` → the active adapter's **IPv4 Address**) and sends it to the client.
4. The client enters that IPv4 address and matching port, then clicks **CONNECT**.
5. If Windows Firewall prompts, permit the app on the **Private networks** profile
   only, and only if this is a network you trust.

The default `127.0.0.1` address is for two game processes on the same computer;
it will not reach another computer. This experimental TCP transport is for trusted
LANs only. It does not yet authenticate or encrypt peers: do not use it over the
public internet, do not port-forward it, and do not expose the listening port.

## In-game tools

- **TRADE** shows both cities and sends selected resources.
- **CHAT/SAVE** provides chat, synchronized multiplayer saves and loading.
- Pause and game speed are shared between connected players.
- Each player keeps control of their own city.

## Saving

If the host enters `survival`, the synchronized file is named
`survival_multiplayer`. Every player must have the matching save available when
continuing the session.

## Compatibility

Frostpunk 1.6.1 and 1.6.2 are supported. Compatibility is checked from the
game's engine code at startup instead of requiring one whole-file SHA-256.
This is a two-player community test build. Frostpunk and Steam are not included.
The release ZIP includes a Valve-signed Steamworks redistributable for the
network bridge but no Frostpunk files or Sandboxie test helpers.

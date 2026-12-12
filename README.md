# 🚨 Frostpunk Multiplayer — Steam P2P Community Test 🚨

**Multiplayer experiences for single-player games.**

This project adds a Steam P2P multiplayer layer to Frostpunk. Each player
controls an independent city. The host selects the map, scenario and difficulty;
the client receives the same selection and starts automatically.

> This is an experimental two-player community test build. Frostpunk and Steam
> are not included.

## Download and install

Download the latest ZIP from the repository's Releases page, extract it as one
folder, and keep the included EXE and DLL files together. Run
`FrostpunkMultiplayerLauncher.exe`; it starts Frostpunk and loads the mod.

Do not copy the mod files into the Frostpunk installation directory.
In Frostpunk's display settings, use **Windowed**, not Fullscreen: the custom
TRADE and CHAT/SAVE overlay does not work in Fullscreen. Sandboxie and the
same-PC two-copy test helpers are not part of the player release.

## Connect through Steam

1. Both players run the launcher and open **Multiplayer → Steam** in Frostpunk.
2. Each enters the other player's 17-digit SteamID64.
3. Both click **Connect**. The first player to click becomes the host.
4. The host chooses **Endless** or **Story Scenario**, a map and a difficulty.
5. The client receives the same map and difficulty and starts automatically.

Inside the game, **TRADE** handles resource transfers and **CHAT/SAVE** handles
chat and synchronized multiplayer saves. Pause and game speed are shared.

## Connect over LAN / direct IP

1. Both players choose **Multiplayer → Local Network**.
2. The host clicks **HOST** and keeps the displayed port (default 27020).
3. The host shares their private/local IPv4 address with the other player.
4. The client enters that address and the same port, then clicks **CONNECT**.

This TCP mode is intended for a trusted home or private LAN. Do not expose the
port to the public internet or configure router port-forwarding: this experimental
transport does not yet provide authenticated, encrypted peer connections. Windows
may ask to allow the game/mod through the private-network firewall; allow it only
on networks you trust.

## Compatibility

Frostpunk 1.6.1 and 1.6.2 are supported. The launcher does not reject a game
because its whole-file hash differs; the injected mod resolves and validates
the required Liquid Engine functions from masked code signatures at runtime.
Unknown builds fail closed with the missing signature named in
`FrostMenuMod.log`.
Every player needs a separate Steam account and a separate Frostpunk install.
Steam AppID 480 is used for the test transport.

For the complete player guide, see [`docs/PLAYER-GUIDE.md`](docs/PLAYER-GUIDE.md).
For the downloaded package, see [`packaging/README.txt`](packaging/README.txt).

## Development

The known builds are covered by an offline compatibility test and runtime
signature validation. Reverse-engineering notes, protocol details and native
layout research are kept under `notes/`.
Build scripts are under `scripts/`. The player ZIP does not ship Frostpunk
assets or game data; it includes a Valve-signed Steamworks redistributable for
the network bridge.

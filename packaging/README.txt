FROSTPUNK MULTIPLAYER — STEAM P2P + LOCAL NETWORK COMMUNITY TEST

Turn Frostpunk into a shared survival experience: every player controls an
independent city, while the host controls the map, scenario, difficulty and
start.

THIS IS A TWO-PLAYER COMMUNITY TEST BUILD

Project source
--------------
https://github.com/TRMashedelf/Frostpunk_multiplayer

This release is built as ordinary native Windows files without an executable
packer, obfuscator, password-protected archive or self-extracting wrapper.
SHA256SUMS.txt contains SHA-256 checksums for the release files and documents.

Requirements
------------
- Windows 10/11 64-bit.
- Frostpunk 1.6.1 or 1.6.2. The mod checks supported engine signatures at startup.
- Each player must own and install Frostpunk separately. The game is not included.
- Frostpunk must run in WINDOWED mode. The custom TRADE and CHAT/SAVE overlay
  does not work in Fullscreen mode.
- Steam P2P mode requires Steam running and online, with a different Steam
  account for each player. The Steam test AppID 480 is used automatically.
- Local Network mode connects directly by private IPv4 address and TCP port;
  players enter the host's LAN address rather than a SteamID64.

Install
-------
1. Extract the entire release folder. Keep all included EXE and DLL files
   together in the same folder.
2. Do not copy these files into the Frostpunk installation folder.
3. Run FrostpunkMultiplayerLauncher.exe. It starts Frostpunk and loads the mod.
   If Frostpunk is already open, the launcher attaches to that process.
4. In Frostpunk's display settings select Windowed, not Fullscreen. Restart
   the game if the display-mode change does not take effect immediately.

Choose a connection method
--------------------------

STEAM P2P
---------
1. Both players open Multiplayer in the Frostpunk main menu and select Steam.
2. Each player enters the other player's 17-digit SteamID64.
3. Both click Connect. The first player to click Connect becomes the host.
4. The host chooses Endless or Story Scenario, selects the map and difficulty,
   then starts the game.
5. The client receives the same launch settings and starts automatically.

LOCAL NETWORK (DIRECT IPv4)
---------------------------
1. Both players open Multiplayer and select Local Network.
2. The host clicks HOST. The default TCP port is 27020; use another port only
   when both players agree to use the same alternative.
3. On the host computer, run ipconfig and find the IPv4 Address for the active
   network adapter. Give that private LAN address and the port to the client.
4. The client enters the host's private IPv4 address and matching port, then
   clicks CONNECT. Do not enter 127.0.0.1 when connecting from another computer:
   that address refers only to the local computer.
5. If Windows Firewall prompts on the host, allow the application on the
   Private networks profile only, and only on a network you trust.

LAN SECURITY WARNING: The direct Local Network transport uses TCP and does not
currently authenticate peers or encrypt traffic. Use it only on a trusted
private LAN. Do not use it over the public internet, do not port-forward the
port, and do not expose the listening port to untrusted networks.

In-game tools
-------------
- TRADE provides resource transfers between the two cities.
- CHAT/SAVE provides chat and coordinated multiplayer save/load.
- Pause and game speed are shared between connected players.
- Each player keeps control of their own city.

Saving and continuing
---------------------
The host enters a save name such as survival. The multiplayer save is stored
as survival_multiplayer. Every player keeps their own city save and must have
the matching multiplayer save available when continuing. To continue later,
start both games, connect again using the same transport, and load the matching
multiplayer save through CHAT/SAVE.

Current limits
--------------
- Two players are supported in this community build.
- Frostpunk 1.6.1 and 1.6.2 are covered by the compatibility scanner.
- The ZIP does not include Frostpunk game files or Sandboxie. It includes a
  Valve-signed Steamworks redistributable used by the network bridge.
- The direct LAN transport is experimental and is intended for trusted private
  networks only.
- This is a test build for playing with friends; expect bugs and report them
  through the project's GitHub issue tracker.

Troubleshooting
---------------
- If compatibility scanning fails, send FrostMenuMod.log to the developer. It
  identifies the engine signature that could not be resolved safely.
- If Steam P2P cannot connect, confirm both players are online in Steam and
  have entered the correct 17-digit SteamID64 values.
- If LAN cannot connect, confirm both computers are on the same trusted LAN,
  the client has the host's current private IPv4 address and matching port, and
  the host's firewall permits the app on Private networks. Do not use
  127.0.0.1 from a second computer.
- Restart both game processes after replacing the mod files.
- If TRADE or CHAT/SAVE is hidden or unresponsive, switch Frostpunk to
  Windowed mode. Fullscreen is not supported by the custom overlay.
- Do not disable Windows Defender or add a broad antivirus exclusion. If a file
  is blocked, report the exact detection name and its SHA-256 on the project's
  GitHub issue tracker so the build can be reviewed and submitted as a possible
  false positive.

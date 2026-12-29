# Per-app split tunneling (desktop)

How application split tunneling works on Linux, macOS and Windows. This doc details
architecture, how traffic is decided, and what it doesn't cover. The code lives in the
`splitengine`, `appsplit` and `vpn/firewall` packages.

## Architecture

One userspace engine for all three platforms, between the TUN and WireGuard:

```
app ─► OS routes ─► TUN ─► DNS engine ─► split engine ─┬─ Tunnel ─► WireGuard ─► peer
                                                       ├─ Bypass ─► gVisor ─► relay socket (physical NIC)
                                                       └─ Block  ─► TCP RST / ICMP unreachable
```

- **Tunnel**: the packet goes on to WireGuard unchanged.
- **Bypass**: gVisor terminates the app's TCP or UDP connection, and a relay opens the same
  connection outside the tunnel, out the interface the OS routes the destination to (a network
  behind a second NIC or a VM switch), else out the physical interface with the default route.
  The destination sees the machine's real address.
- **Block**: the engine refuses the connection back to the app. A TCP connection gets a reset. A
  UDP packet gets an ICMP "port unreachable" reply, which tells the app nothing is listening.

The OS routes everything into the tunnel and only the engine can let a flow out, so the design
fails closed. A flow the engine can't decide stays in the tunnel. That holds for traffic that
enters the TUN. What the OS routes around the tunnel never hits the engine (see What the engine
never sees), nor does host-guest traffic of local VMs and containers (see
[local-networks.md](local-networks.md)). Application matching is best-effort at the OS boundary.
Shared system services act for many apps, and an app is known by its process and ancestors (see
Known limitations).

The engine is always installed in VPN mode, so rules can arrive while a tunnel is up. With no
rules it passes every packet on untouched. In proxy mode the rules are ignored.

The DNS engine sits in front, so a query it answers (encrypted upstreams, blocking) never
reaches the split engine. Its upstream sockets belong to the daemon, whose traffic always
tunnels.

## How a flow is decided

A verdict is decided once per flow (protocol, source, destination) and kept while the flow is
active. The first matching rule wins:

| # | Rule | Verdict |
|---|------|---------|
| 1 | Port 53 to one of the tunnel's DNS servers | Tunnel |
| 2 | Owner can't be found (no lookup, socket gone, process gone) | Unknown |
| 3 | Owner is the daemon | Tunnel |
| 4 | Owner or an ancestor (up to 32) is on the block list | Block |
| 5 | Include: owner or an ancestor listed -> Tunnel, else Bypass | |
| 6 | Exclude: owner or an ancestor listed -> Bypass, else Tunnel | |
| 7 | No mode (block list only) | Tunnel |
| 8 | Bypass with the kill switch on, to a destination it doesn't let out | Block |

- **Unknown** is tunneled. Non-TCP/UDP packets (ICMP, GRE) and fragments whose first fragment
  wasn't seen are considered "Unknown" too. The same with traffic the host forwards for its
  containers and VMs, which has no socket on the host. There's no option to block it, as ping
  and guests would break for little gain since DNS goes through the tunnel for every app anyway.
- A listed app's children (helpers, a script a terminal runs) follow its rule. Block is checked
  at every level and wins over a split match higher up.
- macOS: when the owner's own line doesn't settle it, the walk runs again from the app macOS
  holds responsible for the process, which catches the XPC services launchd starts for an app.
  Shared services stay their own.
- If an include list has no matches on the host (every entry invalid or of a kind the OS can't
  match), everything is tunneled. The block list still applies in this case, and an error is
  logged. A tunnel never fails to start in this case, which matters for auto-tunnel.

A new flow's owner lookup doesn't stall other traffic. Its packets wait for the verdict, then go
on in order or are rejected. If the policy changes while a flow waits, its held packets are
dropped and the next packet is decided under the new policy.

## Behavior by mode

| | No mode | Include | Exclude |
|---|---|---|---|
| Listed app | – | Tunnel | Bypass |
| Unlisted app | Tunnel | Bypass | Tunnel |
| Blocked app | Block | Block | Block |
| Unknown, ICMP, other protocols | Tunnel | Tunnel | Tunnel |
| DNS to the tunnel's servers | Tunnel | Tunnel | Tunnel |
| The daemon's own traffic | Tunnel | Tunnel | Tunnel |

With the kill switch on, every Bypass becomes Block unless the destination is a range the kill
switch allows (an allowed local network that the tunnel config keeps outside the tunnel). With a
full tunnel, a bypassed app reaches the LAN with the kill switch on only when the config puts
the local ranges in DisallowedIPs. See [local-networks.md](local-networks.md).

## Kill switch

This section refers to the user's kill switch, not a full tunnel's own blocking. Turning it on:

1. The kill switch is marked on, and every engine is told.
2. Every relay to a destination no longer allowed is reset.
3. Every engine re-decides its flows, aborting relays that are no longer Bypassed.
4. The firewall rules go in.

New flows read the live state, and new relay dials outside the allowed ranges are refused, so
nothing bypasses between the steps. If the firewall can't be read, the kill switch counts as on.
The firewall publishes what the kill switch lets out whenever its inputs change, so a decision
never waits on a reload. Turning it off marks it off first. Until the rules are gone, the kernel
still drops new relays.

**Relay guard.** Every relay dial goes through a guard. It refuses a dial while the kill switch
is on unless it's to an allowed range, checks again once the socket is open, and resets open
relays that stop being allowed without sending buffered data. On Windows that matters because
WFP authorizes a connection when it opens.

**Kernel backstops** function behind the engine and the guard. On Linux and macOS, relay sockets
carry a marker the firewall recognizes (a fwmark on Linux and on macOS a TOS value on IPv4 and a
reserved local port range on IPv6, as pf can't match TOS there). With the kill switch on, the
firewall stops passing marked traffic, so a relay the engine wrongly allowed is dropped. Windows
has no backstop (see Known limitations).

## Live changes

| Change | Existing connections |
|---|---|
| Split list, mode or block list | Re-decided on their next packet. Relays no longer Bypassed are aborted |
| Kill switch on | Bypassed connections cut first (above) |
| Kill switch off, local networks | Re-decided. Relays to ranges no longer allowed are cut |
| Tunnel → Bypass, live TCP | Reset mid-stream. The app reconnects and bypasses |
| Bypass → Tunnel | Relay aborted. The app reconnects through the tunnel |

## What the engine never sees

Traffic routed outside the TUN skips every rule. This includes DisallowedIPs, the route to the
peer endpoint, loopback, and destinations a split tunnel doesn't route. The block list only
blocks traffic headed into the tunnel.

## Protocols

| | Bypass | Block |
|---|---|---|
| TCP | relayed | reset |
| UDP | relayed per flow | ICMP port unreachable (Windows Defender drops it, the app times out) |
| ICMP, others | never bypassed | never blocked |
| Fragments | follow their first fragment | same |

IPv6 is handled like IPv4. A bypassed IPv6 flow goes out natively when the host has an IPv6
route, and is refused when it doesn't, rather than sent into the tunnel. With the kill switch on
it's refused like any bypass, unless the destination is an allowed local network the config
keeps outside the tunnel. The kill switch blocks IPv6 outside the tunnel like IPv4, but lets
neighbor discovery through so the link keeps working.

## Owner lookup

| | How |
|---|---|
| Linux | the kernel's socket diagnostics (sock_diag) find the socket, then an index maps it to its process |
| macOS | the kernel's socket list, which gives the socket's effective process (the app a system service acts for) |
| Windows | the TCP and UDP owner tables. A parent that started after its child holds a reused PID and isn't counted as an ancestor |

A UDP socket bound to the unspecified address matches by port when nothing matches exactly.

## App identity

| | A rule is | Matches |
|---|---|---|
| Linux | an executable file or folder, a desktop entry, a Flatpak id or a snap name | the exe, anything under a listed folder, or the systemd scope the launcher puts the app in |
| macOS | a file or folder, usually an `.app` | the exe or anything under the folder |
| Windows | a file or folder | same, case-insensitive. A Store package folder matches its package family across updates, and any process with that package identity, sparse packages included |

Kinds an OS can't match are dropped when the rules are parsed, and so are the root folder and
drive roots, which hold every program.

A rule path through a link (a symlink, or on Windows a junction) also matches what it points to.
Links are resolved again for every decision, so when an update repoints a link (`python3` to a
new version, Homebrew, WinGet's links), the next connection follows it.

## Limits

- A flow's verdict is kept until it's idle for 2 minutes. A UDP relay closes after 1 minute
  idle. The flow table has a size limit. When it's full, idle flows are dropped first, and after
  that new flows are decided per packet.
- A verdict belongs to one connection, not to its ports. A TCP SYN is always decided fresh, so a
  new connection on an earlier connection's ports, even from another app, never takes the
  previous verdict. UDP has no connection start. On Linux every UDP verdict on a port ends as
  soon as an app's socket on it closes (the kernel's socket destroy notices). macOS and Windows
  don't offer this functionality in userspace. For them, a bypass ends with its relay, and
  another app sending from the same port to the same destination soon after a socket closes can
  take the previous connection verdict. This could be a bypass while the relay is up (up to a
  minute idle window), or a tunnel verdict past the block list while the flow is kept (up to two
  minutes idle window).
- Bypass costs about as much CPU as tunneling.

## Failure modes

| Failure | Result |
|---|---|
| Owner lookup fails | Tunnel |
| Firewall state unreadable | Kill switch treated as on |
| Kill switch rules fail | Earlier state kept, error returned |
| Engine lets a flow bypass during the kill switch | The guard refuses or resets it. Linux and macOS also drop it in the kernel |
| Engine and guard both wrong | Linux, macOS: kernel drops it. Windows: leaks |
| Rules fail to apply when a tunnel's rules change | The earlier rules stay in force and an error is returned |
| Rules fail to apply when a tunnel starts or stops, or the kill switch changes | The host keeps the rules it had, and the tunnel's status shows the rules as unapplied so they can be sent again |
| Daemon crash | Relays die with it. Kill switch rules stay |

## Known limitations

- **DNS follows the tunnel, not the app.** Apps resolve through the system resolver, so with DNS
  set in the tunnel a bypassed app's lookups go through the tunnel too.
- **Services** are matched like any process, by their executable. A Linux systemd service or a
  macOS launchd daemon is its own program, so a rule on its file matches it. A service that runs
  in an interpreter matches as the interpreter. A Windows service with its own exe matches the
  same way, but most of the built-in services (Windows Update, BITS, Delivery Optimization, DNS
  Client) run in `svchost.exe`, so they follow its rule and can't be split one by one.
- **Shared system services** act for many apps and follow their own verdict unless they hand the
  socket to the app. macOS system services usually do this (the socket's effective process),
  except `nsurlsessiond` background downloads. Windows has no such handoff, so BITS downloading
  for another app follows svchost.
- **Windows UDP block** times out instead of failing at once (Defender drops the ICMP reply).
- **No Windows kernel backstop.** Relays run in the daemon, which WFP permits by its AppID, so
  the firewall can't tell relay traffic from the daemon's own. Separating them would need the
  relays in their own process or a kernel driver. It was left out of scope.
- **Blocked apps reach ranges outside the tunnel** (DisallowedIPs), since that traffic never
  enters the TUN.
- **ICMP from a bypassed app** goes through the tunnel.

## Android

The engine isn't used on Android. Android splits apps with VpnService.

# Local networks, DisallowedIPs and the kill switch (desktop)

How core decides, on desktop, what may leave outside the tunnel.

## The model

- **Routing comes from the config.** AllowedIPs go into the tunnel, DisallowedIPs stay out. A
  full tunnel captures everything (including the LAN), and a config that puts the local ranges
  in DisallowedIPs keeps the LAN outside.
- **The network never decides.** A route the network installs inside AllowedIPs never pulls
  tunneled traffic out (TunnelCrack's LocalNet attack):
  - Linux: each split AllowedIPs prefix goes into the tunnel's routing table. That table is
    checked before the main table. A local route for the same range, or a more specific one,
    never wins.
  - macOS, Windows: the firewall blocks every destination the config tunnels on every interface
    except the tunnel. This applies to each address family a tunnel routes, with the kill switch
    on or off. If the OS still sends a tunneled range to the local network, that traffic is
    blocked instead of leaking.
- **The kill switch wins.** While it's on, nothing leaves outside the tunnel except the allowed
  local networks, and only where the config also keeps them outside the tunnel.

The firewall blocks traffic outside the tunnel when any of these is true:

- The kill switch is on, with or without a tunnel.
- A full tunnel is up. It blocks the address family it captures, and the other family too if the
  tunnel can't carry it.
- On macOS and Windows, any tunnel is up. This blocks only the destinations the tunnel routes,
  so a network can't pull them out of the tunnel.

Otherwise nothing is filtered, and the host and its guests follow normal routing.

What may leave outside the tunnel is decided per address family (IPv4, IPv6), in two steps.

First, the config decides:

- If the tunnel routes some of the family, everything it doesn't route may leave, plus its
  DisallowedIPs.
- If the tunnel blocks the family but routes none of it, only its DisallowedIPs may leave.
- If no tunnel covers the family, the config doesn't limit it, and everything may leave.

Then, with the kill switch on, only the allowed local networks within that set may leave. With
no tunnel, that's all the allowed local networks.

The split engine uses the same set. With a full tunnel and the kill switch on, a bypassed app
reaches the LAN only when its ranges are in DisallowedIPs and are also allowed local networks.

Some traffic is always allowed while the firewall blocks:

- loopback and the tunnel itself
- the daemon's own sockets that set up the tunnel and reach the peer's endpoint
- DHCP (v4 and v6) for the host as a client. On Linux the host can also be the DHCP server for
  its guests, as libvirt and LXD set up with dnsmasq, and that is allowed too.
- IPv6 neighbor discovery
- on Linux, ICMP errors that belong to an allowed flow. This lets a guest behind the host learn
  the tunnel's smaller MTU.

## Containers and VMs

While the firewall blocks, traffic from containers and VMs is handled as follows. The firewall
decides by address, never by interface name.

- **Linux:** traffic the host forwards for containers and VMs has its own rules.
  - Traffic into or out of the tunnel is accepted.
  - Traffic that stays within one bridge is accepted, since it can't leave that bridge. This
    includes bridges created while the firewall blocks.
  - Traffic between a guest and the local network is accepted only when the tunnel config keeps
    both its source and its destination outside the tunnel. With the kill switch on, both must
    also be allowed local networks. A container on a Docker bridge can reach a printer on the
    LAN this way. Both ends must match, so a guest's private address alone never gets its
    traffic to the internet.
  - Everything else is dropped.

  If the tunnel's AllowedIPs cover a bridge's subnet, the host sends traffic for those
  containers into the tunnel. This happens with a full tunnel and with a split tunnel whose
  ranges are wide enough. The host reaches those containers only when the subnet is in
  DisallowedIPs.
- **macOS:** packets from a NAT guest are let in on its virtual NIC, so the host can forward
  them into the tunnel. pf stops them from leaving through the physical NIC.
  - As on Windows, a guest can also reach the tunnel's routes inside private address space, such
    as a corporate subnet.
  - The guest's DHCP is allowed.
  - Our pf rules run after Apple's internet sharing rules. Those rules allow traffic within the
    vmnet subnet, so a vmnet guest (UTM, Lima) and the host can reach each other even with the
    kill switch on and local networks not allowed. This includes the host's DNS forwarder.
  - Other traffic between host and guest, such as on Parallels' own adapters, follows the same
    rules as traffic on the physical NIC. It must be to a range the tunnel config keeps outside
    the tunnel, and with the kill switch on that range must also be an allowed local network.
  - Forwarded packets pass through pf on the physical NIC, so the rule that keeps tunneled
    destinations off other interfaces applies to guests too.
- **Windows:** WSL2 and other Hyper-V guests send traffic through the Hyper-V virtual switch,
  and WFP doesn't see that traffic. On Windows 11 22H2 and later, the Hyper-V firewall is
  configured while the host blocks. This is done for each VM creator, such as WSL and Docker
  Desktop's WSL backend.
  - Outbound traffic is blocked by default, and the Hyper-V firewall is turned on whatever the
    Defender profiles say.
  - A guest may reach what the host may reach outside the tunnel, plus what the tunnel routes. A
    full tunnel's default route doesn't open private ranges to guests.
  - A failed change is retried until it succeeds.
  - The settings persist, so after a crash guests stay blocked like the host. Each creator's own
    settings are restored when blocking ends, unless another instance of the daemon still
    blocks.
  - The Hyper-V firewall filters guest traffic by destination address at the virtual switch.
    It can't see whether the host then sends that traffic into the tunnel or out the physical
    NIC, so it allows every destination the tunnel routes. If the network installs a route that
    wins over the tunnel for some of those ranges, a guest's traffic to them leaves outside the
    tunnel. The host's own traffic to those ranges is still blocked by WFP.
  - Windows 10, Windows Sandbox and other Hyper-V VMs aren't covered.

With a full tunnel, the host reaches its containers and VMs only when their ranges are in
DisallowedIPs. With the kill switch on, those ranges must also be allowed local networks.

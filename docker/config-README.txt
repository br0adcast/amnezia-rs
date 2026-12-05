amnezia-rs profile directory
============================

Put one configuration file into this directory (keep this README.txt in place;
it is ignored):
  - an AmneziaWG .conf file (client or server, 0..N [Peer] sections), or
  - an Amnezia JSON export (client), or
  - a text file holding a vpn:// key (client), or
  - a raw UAPI config file (a line starting with private_key= and no [Interface]).

Keep only one profile file here. After adding or replacing it, restart the
container:
  Linux Docker: docker restart <container>
  RouterOS:     /container/stop <name>
                (wait until the container status is stopped)
                /container/start <name>

Set AWG_MODE=client (default) or AWG_MODE=server. For raw UAPI files (or .conf
files without Address=), supply the tunnel CIDR(s) via AWG_ADDR.

The container reads the file at every start and never changes it. Amnezia
subscription keys (Amnezia Premium, Amnezia Free) hold no tunnel settings and
are not supported. See README.md and docs/ for the full guide.

"""Aria's web front-end.

Two things live here:

``api.py``
    An HTTP API over Aria's tools and agent. This is the contract: the PWA in
    ``static/`` is one client, and the Flutter app will be another. Neither
    front-end is allowed to know anything the API does not expose, so they can
    never drift apart.

``static/``
    The installable web app. Responsive: a three-pane workbench on a desktop,
    bottom tabs on a phone.

Aria analyses files on *this* machine. A phone cannot run Ghidra and does not
have your binaries on it, so the phone app is a client and this process does
the work. That means this server can read files on your PC, which is why it
binds to localhost and requires a token unless you deliberately say otherwise.
"""

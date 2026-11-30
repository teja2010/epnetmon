# Steps

## 1 init aya

Read aya docs, and setup a simple cgroup_skb egress program that does nothing
Code should compile, and the program should load.

## 2 track sockets

Setup a simple cgroup_skb program ingress/egress that reads the sk cookie.
See [bpf_get_socket_cookie](https://docs.ebpf.io/linux/helper-function/bpf_get_socket_cookie/)
Then does adds it to a simple LRU Hashmap.
Allow all packets. Must be attached with AllowMultiple.

## 3 init ratatui

Read ratatui docs, and setup a simple UI that simply reads the bpf map and shows cookies in the UI.

## 4 track packets

Update to a per-cpu lru hash map that maps key:cookie to value:{rx_count, rx_bytes, tx_count, tx_bytes}

For each packet, lookup socket cookie, lookup hashmap. If entry is missing create a new one.
Then update counts for that entry.

## 5 read counts in userspace

Read hash map, and track increase in counts.
Sum each cpu's counts for the same cookie to get global counts.
Handle LRU eviction which can lead to counts decreasing.

## 6 tui show counts

Update ratatui to read the counts and show them against socket cookies

## 7 socket details

Add details to each sock entry:
Given a socket cookie: read and cache it's 5 tuple and process name.
lookup socket from cookie from userspace using sock_diag calls. this also gives inode,
lookup inode to get pid/comm of process that owns it by reading entries in /proc/.
(verify that bpf cookie can be read from sock_diag)

# Design Limitations

Limitations we are okay for the intial version

1. LRU hash map entries eventually expire, we dont delete them with an explicit delete. Sometimes an unused open socket can also get cleaned up. That could cause some inaccuracies.
2. We dont care about sockets that existed before epnetmon started.
3. Check where ingress cgroup_skb program is run. Can it have skb->sk == NULL? i.e. will it always run after socket lookup?
5. GRO/GSO will cause some reduced pkt byte values compared to what is measured on the device.
6. Accepted sockets wont show up in SOCK_CREATE program. skip this for now.
7. sock diag only sees sockets in current ntw namespace. /proc only sees processes in pid namespace

# cl-pnet-dns-plain

Plain DNS (UDP/TCP) transport for DNS messages.

Queries use UDP first and automatically retry over TCP when the response has
the TC (truncated) bit set, as required by RFC 1123 6.1.3.2 and RFC 7766
6.2.3. `:protocol :tcp` forces TCP from the start.

## License

GPL-3.0-or-later

# cl-pnet-dns-libs

DNS codec and resolver systems built on the `cl-pnet` event loop. Each system
keeps its own ASDF and package names.

| System | What it does |
| --- | --- |
| `cl-pnet-dns` | The all-in-one system: DNS message codec, endpoint registry, and the combined plain/DoT/DoQ/DoH API |
| `cl-pnet-dns-plain` | Plain DNS query helper |
| `cl-pnet-dns-dot` | DNS-over-TLS (DoT) query helper |
| `cl-pnet-dns-doq` | DNS-over-QUIC (DoQ) query helper |
| `cl-pnet-dns-doh` | DNS-over-HTTPS (DoH) query helper over HTTP/1.1, HTTP/2 and HTTP/3 |

`cl-pnet-dns` is the all-in-one system combining the four separate protocol
systems. Each protocol has a single implementation in its own
`cl-pnet-dns-*` system; `cl-pnet-dns` only adapts those implementations to the
unified endpoint API and does not duplicate them.

TLS comes from [`cl-ssl`](https://github.com/turtle-bazon/cl-ssl) through
`cl-pnet-tls`; these systems do not implement a TLS stack of their own.

## Example

`cl-pnet-dns` encodes the DNS message and calls back with the answer as a
plain DNS message, unwrapped from the transport. The default endpoint is
plain DNS at the resolver's IP address on port 53: it uses UDP first and
automatically retries over TCP when a response is truncated (RFC 1123 6.1.3.2,
RFC 7766 6.2.3). Pass `:protocol :tcp` only to force TCP, or `:protocol :dot`,
`:protocol :doq` or `:protocol :doh` for an encrypted DNS resolver.

```lisp
(defun resolve-a (name &key (server "127.0.0.1") (port 53))
  (let* ((endpoint (cl-pnet-dns:make-dns-endpoint
                    :host server :port port :timeout 5))
         (query (cl-pnet-dns:encode-dns-message
                 (cl-pnet-dns:make-dns-query name
                                             :type cl-pnet-dns:+dns-type-a+
                                             :id 42)))
         (answer nil)
         (error nil)
         (done nil))
    (cl-pnet-dns:dns-query-async
     endpoint query
     :on-answer (lambda (bytes) (setf answer bytes done t))
     :on-error (lambda (reason) (setf error reason done t)))
    (loop until done do (cl-pnet:event-loop-run-once))
    (when error
      (error "DNS query failed: ~A" error))
    (let ((message (cl-pnet-dns:decode-dns-message answer)))
      (mapcar (lambda (octets) (map 'list #'identity octets))
              (cl-pnet-dns:extract-addresses message)))))
```

The protocol-specific systems expose direct asynchronous and synchronous
helpers that take and return plain DNS message octets:

- `cl-pnet-dns-plain:dns-plain-query` and `dns-plain-query-sync`
- `cl-pnet-dns-dot:dns-dot-query` and `dns-dot-query-sync`
- `cl-pnet-dns-doq:dns-doq-query` and `dns-doq-query-sync`
- `cl-pnet-dns-doh:dns-doh-query` and `dns-doh-query-sync`, plus the
  `dns-doh-query-h2` / `dns-doh-query-h3` and synchronous variants

Queries are non-blocking unless a synchronous wrapper is used; the
asynchronous forms report success and failure on the event loop.

## Portability

The systems are tested on **SBCL, Clozure CL and ECL** on Linux, macOS,
Windows and FreeBSD.

## License

GPL-3.0-or-later. See `LICENSE`.

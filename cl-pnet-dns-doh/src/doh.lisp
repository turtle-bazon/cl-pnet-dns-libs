(in-package #:cl-pnet-dns-doh)

;;; DoH: RFC 8484. The DNS message is an HTTP entity (POST body with
;;; Content-Type application/dns-message), so the transport strips the HTTP
;;; framing and hands the caller the bare DNS message.
;;;
;;; This is the single DoH transport implementation, covering HTTP/1.1,
;;; HTTP/2 and HTTP/3.  CL-PNET-DNS adapts it to the endpoint/transport
;;; registry.

;;; ---- Shared state ----

(defstruct doh-query-state
  message
  on-response
  on-error
  delivered-p
  tls-client
  cleanup)

(defun %buffer-append (buf data)
  (loop for b across data do (vector-push-extend b buf)))

(defun %append-octets (a b)
  (let ((out (make-array (+ (length a) (length b))
                         :element-type '(unsigned-byte 8))))
    (replace out a :start1 0)
    (replace out b :start1 (length a))
    out))

(defun %settle (state callback result)
  (unless (doh-query-state-delivered-p state)
    (setf (doh-query-state-delivered-p state) t)
    (let ((cleanup (doh-query-state-cleanup state)))
      (setf (doh-query-state-cleanup state) nil)
      (when cleanup
        (ignore-errors (funcall cleanup))))
    (when callback
      (funcall callback result))))

(defun %deliver (state response)
  (%settle state (doh-query-state-on-response state) response))

(defun %fail (state condition)
  (%settle state (doh-query-state-on-error state) condition))

(defun %cancel (state)
  (%settle state nil nil))

;;; ---- HTTP/1.1 ----

(defun %doh-request-octets (server path hostname message)
  (let* ((host (or hostname server))
         (req (cl-http1-codec:%make-http-request
               :method "POST"
               :uri path
               :version-major 1
               :version-minor 1
               :headers (list (cons "Host" host)
                              (cons "Content-Type" "application/dns-message")
                              (cons "Accept" "application/dns-message"))
               :body message)))
    (cl-http1-codec:serialize-http-request req)))

(defun %h1-body-length-known-p (response)
  (let ((headers (cl-http1-codec:http-message-headers response)))
    (or (assoc "content-length" headers :test #'string-equal)
        (let ((encoding (cdr (assoc "transfer-encoding" headers
                                   :test #'string-equal))))
          (and encoding (search "chunked" encoding :test #'char-equal))))))

(defun %try-h1-answer (state buffer closed)
  (let ((octets (coerce buffer '(simple-array (unsigned-byte 8) (*)))))
    (multiple-value-bind (response consumed)
        (cl-http1-codec:parse-http-response octets)
      (declare (ignore consumed))
      (when (and response (or closed (%h1-body-length-known-p response)))
        (let ((status (cl-http1-codec:http-response-status response))
              (body (cl-http1-codec:http-message-body response)))
          (if (and status (>= status 200) (< status 300))
              (if (and body (plusp (length body)))
                  (%deliver state
                            (coerce body
                                    '(simple-array (unsigned-byte 8) (*))))
                  (%fail state
                         (make-condition 'simple-error
                                         :format-control "DoH H1 empty body")))
              (%fail state
                     (make-condition 'simple-error
                                     :format-control "DoH H1 error: HTTP ~A"
                                     :format-arguments (list status))))
          t)))))

(defun dns-doh-query (message &key server (port 443) (timeout 5)
                                  on-response on-error
                                  (path "/dns-query") (verify-mode :peer)
                                  (ca-certificates nil) (hostname nil)
                                  (protocol :h1))
  "Send a DNS MESSAGE over HTTPS to SERVER:PORT (DoH). Calls ON-RESPONSE with
the response octet vector, or ON-ERROR with a condition. PROTOCOL is :h1
(default, TLS/HTTP 1.1), :h2 (TLS/HTTP/2) or :h3 (QUIC/HTTP/3). Returns the
query state and, as a second value, a cancellation function."
  (when (eq protocol :h3)
    (return-from dns-doh-query
      (dns-doh-query-h3 message :server server :port port :timeout timeout
                        :path path :verify-mode verify-mode
                        :ca-certificates ca-certificates :hostname hostname
                        :on-response on-response :on-error on-error)))
  (when (eq protocol :h2)
    (return-from dns-doh-query
      (dns-doh-query-h2 message :server server :port port :timeout timeout
                        :path path :verify-mode verify-mode
                        :ca-certificates ca-certificates :hostname hostname
                        :on-response on-response :on-error on-error)))
  (let ((state (make-doh-query-state
                :message message
                :on-response on-response
                :on-error on-error))
        (buffer (make-array 0 :element-type '(unsigned-byte 8)))
        (timer nil))
    (labels ((cleanup ()
               (when timer
                 (setf timer nil)
                 (ignore-errors (cl-pnet:timer-stop timer)))
               (let ((client (doh-query-state-tls-client state)))
                 (when client
                   (setf (doh-query-state-tls-client state) nil)
                   (ignore-errors
                     (cl-pnet-tls-client:tls-client-close client)))))
             (try-answer (closed)
               (unless (doh-query-state-delivered-p state)
                 (unless (%try-h1-answer state buffer closed)
                   (when closed
                     (%fail state
                            (make-condition
                             'simple-error
                             :format-control
                             "DoH H1 connection closed before answer")))))))
      (setf (doh-query-state-cleanup state) #'cleanup)
      (let ((client (cl-pnet-tls-client:make-tls-client
                     server port
                     :protocols '(:tls-1.2 :tls-1.3)
                     :verify-mode verify-mode
                     :ca-certificates ca-certificates
                     :hostname (or hostname server)
                     :alpn '("http/1.1")
                     :timeout timeout
                     :on-open (lambda (c alpn)
                                (declare (ignore alpn))
                                (setf (doh-query-state-tls-client state) c)
                                (unless (doh-query-state-delivered-p state)
                                  (cl-pnet-tls-client:tls-client-send
                                   c
                                   (%doh-request-octets
                                    server path hostname message))))
                     :on-data (lambda (c data)
                                (declare (ignore c))
                                (unless (doh-query-state-delivered-p state)
                                  (setf buffer (%append-octets buffer data))
                                  (try-answer nil)))
                     :on-error (lambda (c reason)
                                 (declare (ignore c))
                                 (%fail state
                                        (make-condition
                                         'simple-error
                                         :format-control "DoH H1 error: ~A"
                                         :format-arguments (list reason))))
                     :on-close (lambda (c reason)
                                 (declare (ignore c))
                                 (unless (doh-query-state-delivered-p state)
                                   (try-answer t))))))
        (setf (doh-query-state-tls-client state) client)
        (when (null client)
          (%fail state
                 (make-condition 'simple-error
                                 :format-control "Failed to connect"))))
      (when (and timeout (plusp timeout)
                 (not (doh-query-state-delivered-p state)))
        (setf timer
              (cl-pnet:timer-start
               (coerce timeout 'double-float)
               0
               (lambda ()
                 (%fail state
                        (make-condition 'simple-error
                                        :format-control
                                        "DoH query timed out")))))))
    (values state (lambda () (%cancel state)))))

;;; ---- HTTP/2 over TLS ----

(defstruct doh-h2-conn
  tls-client
  (stream-id 1)
  (encoder (cl-http2-codec:make-hpack-encoder))
  (decoder (cl-http2-codec:make-hpack-decoder))
  (headers-buffer (make-array 0 :element-type '(unsigned-byte 8)
                              :fill-pointer 0 :adjustable t))
  (response-buffer (make-array 0 :element-type '(unsigned-byte 8)
                               :fill-pointer 0 :adjustable t))
  (response-body (make-array 0 :element-type '(unsigned-byte 8)
                             :fill-pointer 0 :adjustable t))
  (response-status nil)
  (response-headers nil)
  (end-stream-p nil))

(defun %h2-send (h2 bytes)
  (cl-pnet-tls-client:tls-client-send (doh-h2-conn-tls-client h2) bytes))

(defun %h2-decode-headers (h2)
  (let ((decoded (cl-http2-codec:hpack-decode-headers
                  (doh-h2-conn-decoder h2)
                  (coerce (doh-h2-conn-headers-buffer h2)
                          '(simple-array (unsigned-byte 8) (*))))))
    (setf (doh-h2-conn-response-headers h2) decoded
          (fill-pointer (doh-h2-conn-headers-buffer h2)) 0)
    (let ((status-pair (assoc ":status" decoded :test #'string=)))
      (when status-pair
        (setf (doh-h2-conn-response-status h2)
              (parse-integer (cdr status-pair) :junk-allowed t))))))

(defun %h2-deliver (state h2)
  (let ((status (doh-h2-conn-response-status h2))
        (body (coerce (doh-h2-conn-response-body h2)
                      '(simple-array (unsigned-byte 8) (*)))))
    (cond
      ((and status (>= status 200) (< status 300))
       (if (plusp (length body))
           (%deliver state body)
           (%fail state
                  (make-condition 'simple-error
                                  :format-control "DoH H2 empty body"))))
      (t
       (%fail state (make-condition 'simple-error
                                    :format-control "DoH H2 error: HTTP ~A"
                                    :format-arguments (list status)))))))

(defun %h2-handle-frame (state h2 frame)
  (let* ((header (cl-http2-codec:frame-header frame))
         (type (cl-http2-codec:frame-header-type header))
         (stream-id (cl-http2-codec:frame-header-stream-id header))
         (payload (cl-http2-codec:frame-payload frame)))
    (cond
      ((= type cl-http2-codec:+frame-settings+)
       (unless (logbitp 0 (cl-http2-codec:frame-header-flags header))
         (let ((ack (cl-http2-codec:make-frame
                     :header (cl-http2-codec:make-frame-header
                              :length 0
                              :type cl-http2-codec:+frame-settings+
                              :flags cl-http2-codec:+flag-ack+
                              :stream-id 0)
                     :payload (make-array 0 :element-type '(unsigned-byte 8)))))
           (%h2-send h2 (cl-http2-codec:serialize-frame ack)))))
      ((= type cl-http2-codec:+frame-headers+)
       (when (= stream-id (doh-h2-conn-stream-id h2))
         (multiple-value-bind (frag end-stream-p end-headers-p padded-p priority-p)
             (cl-http2-codec:parse-headers-frame frame)
           (declare (ignore padded-p priority-p))
           (%buffer-append (doh-h2-conn-headers-buffer h2) frag)
           (when end-headers-p (%h2-decode-headers h2))
           (when end-stream-p
             (setf (doh-h2-conn-end-stream-p h2) t)
             (%h2-deliver state h2)))))
      ((= type cl-http2-codec:+frame-continuation+)
       (when (= stream-id (doh-h2-conn-stream-id h2))
         (multiple-value-bind (frag end-headers-p)
             (cl-http2-codec:parse-continuation-frame frame)
           (%buffer-append (doh-h2-conn-headers-buffer h2) frag)
           (when end-headers-p (%h2-decode-headers h2)))))
      ((= type cl-http2-codec:+frame-data+)
       (when (= stream-id (doh-h2-conn-stream-id h2))
         (multiple-value-bind (data end-stream-p)
             (cl-http2-codec:parse-data-frame frame)
           (%buffer-append (doh-h2-conn-response-body h2) data)
           (when end-stream-p
             (setf (doh-h2-conn-end-stream-p h2) t)
             (%h2-deliver state h2)))))
      ((= type cl-http2-codec:+frame-rst-stream+)
       (when (= stream-id (doh-h2-conn-stream-id h2))
         (setf (doh-h2-conn-end-stream-p h2) t)))
      ((= type cl-http2-codec:+frame-goaway+)
       (setf (doh-h2-conn-end-stream-p h2) t))
      ((= type cl-http2-codec:+frame-ping+)
       (unless (logbitp 0 (cl-http2-codec:frame-header-flags header))
         (let ((ack (cl-http2-codec:make-ping-frame payload :ack t)))
           (%h2-send h2 (cl-http2-codec:serialize-frame ack))))))))

(defun %h2-process-buffer (state h2)
  (let ((buf (doh-h2-conn-response-buffer h2)))
    (loop
      (let ((octets (coerce buf '(simple-array (unsigned-byte 8) (*)))))
        (multiple-value-bind (frame consumed)
            (cl-http2-codec:parse-frame octets)
          (when (or (null frame) (zerop consumed)) (return))
          (%h2-handle-frame state h2 frame)
          (let ((remaining (- (length buf) consumed)))
            (if (plusp remaining)
                (progn
                  (replace buf buf :start1 0 :start2 consumed :end2 (length buf))
                  (setf (fill-pointer buf) remaining))
                (setf (fill-pointer buf) 0))))))))

(defun %h2-send-request (h2 message path hostname)
  (let* ((authority (or hostname "localhost"))
         (req-headers (list (cons ":method" "POST")
                            (cons ":path" path)
                            (cons ":scheme" "https")
                            (cons ":authority" authority)
                            (cons "content-type" "application/dns-message")
                            (cons "accept" "application/dns-message")))
         (header-frag (cl-http2-codec:hpack-encode
                       (doh-h2-conn-encoder h2) req-headers))
         (headers-frame (cl-http2-codec:make-headers-frame
                         (doh-h2-conn-stream-id h2) header-frag
                         :end-headers t
                         :end-stream (zerop (length message))))
         (body-bytes (coerce message '(simple-array (unsigned-byte 8) (*)))))
    (%h2-send h2 (cl-http2-codec:serialize-frame headers-frame))
    (when (plusp (length body-bytes))
      (let ((data-frame (cl-http2-codec:make-data-frame
                         (doh-h2-conn-stream-id h2) body-bytes :end-stream t)))
        (%h2-send h2 (cl-http2-codec:serialize-frame data-frame))))))

(defun dns-doh-query-h2 (message &key server (port 443) (timeout 5)
                                     on-response on-error
                                     (path "/dns-query") (verify-mode :peer)
                                     (ca-certificates nil) (hostname nil))
  "Send a DNS MESSAGE over HTTPS/HTTP/2 to SERVER:PORT (DoH). Calls ON-RESPONSE
with the response octet vector, or ON-ERROR with a condition. Returns the query
state and, as a second value, a cancellation function."
  (let ((state (make-doh-query-state
                :message message
                :on-response on-response
                :on-error on-error))
        (h2 (make-doh-h2-conn))
        (timer nil))
    (labels ((cleanup ()
               (when timer
                 (setf timer nil)
                 (ignore-errors (cl-pnet:timer-stop timer)))
               (let ((client (doh-query-state-tls-client state)))
                 (when client
                   (setf (doh-query-state-tls-client state) nil)
                   (ignore-errors
                     (cl-pnet-tls-client:tls-client-close client))))))
      (setf (doh-query-state-cleanup state) #'cleanup)
      (let ((conn (cl-pnet-tls-client:make-tls-client
                   server port
                   :protocols '(:tls-1.2 :tls-1.3)
                   :verify-mode verify-mode
                   :ca-certificates ca-certificates
                   :hostname (or hostname server)
                   :alpn '("h2")
                   :timeout timeout
                   :on-open (lambda (c alpn)
                              (declare (ignore alpn))
                              (setf (doh-query-state-tls-client state) c
                                    (doh-h2-conn-tls-client h2) c)
                              (unless (doh-query-state-delivered-p state)
                                (let ((preface (map '(simple-array (unsigned-byte 8) (*))
                                                    #'char-code
                                                    (concatenate 'string
                                                                 "PRI * HTTP/2.0"
                                                                 (string #\Return)
                                                                 (string #\Linefeed)
                                                                 (string #\Return)
                                                                 (string #\Linefeed)
                                                                 "SM"
                                                                 (string #\Return)
                                                                 (string #\Linefeed)
                                                                 (string #\Return)
                                                                 (string #\Linefeed)))))
                                  (%h2-send h2 preface))
                                (let ((settings
                                        (cl-http2-codec:make-settings-frame
                                         (cl-http2-codec:settings-to-alist
                                          (cl-http2-codec:make-settings)))))
                                  (%h2-send h2
                                            (cl-http2-codec:serialize-frame
                                             settings)))
                                (%h2-send-request h2 message path hostname)))
                   :on-data (lambda (c data)
                              (declare (ignore c))
                              (unless (doh-query-state-delivered-p state)
                                (%buffer-append
                                 (doh-h2-conn-response-buffer h2) data)
                                (%h2-process-buffer state h2)))
                   :on-error (lambda (c reason)
                               (declare (ignore c))
                               (%fail state
                                      (make-condition
                                       'simple-error
                                       :format-control "DoH H2 error: ~A"
                                       :format-arguments (list reason))))
                   :on-close (lambda (c reason)
                               (declare (ignore c))
                               (unless (doh-query-state-delivered-p state)
                                 (%fail state
                                        (make-condition
                                         'simple-error
                                         :format-control "DoH H2 closed: ~A"
                                         :format-arguments (list reason))))))))
        (setf (doh-query-state-tls-client state) conn
              (doh-h2-conn-tls-client h2) conn)
        (when (null conn)
          (%fail state
                 (make-condition 'simple-error
                                 :format-control "Failed to connect"))))
      (when (and timeout (plusp timeout)
                 (not (doh-query-state-delivered-p state)))
        (setf timer
              (cl-pnet:timer-start
               (coerce timeout 'double-float)
               0
               (lambda ()
                 (%fail state
                        (make-condition 'simple-error
                                        :format-control
                                        "DoH H2 query timed out")))))))
    (values state (lambda () (%cancel state)))))

;;; ---- HTTP/3 over QUIC ----

(defun dns-doh-query-h3 (message &key server (port 443) (timeout 5)
                                     on-response on-error
                                     (path "/dns-query") (verify-mode :peer)
                                     (ca-certificates nil) (hostname nil))
  "Send a DNS MESSAGE over HTTP/3 (QUIC) to SERVER:PORT (DoH). Calls ON-RESPONSE
with the response octet vector, or ON-ERROR with a condition. Returns the query
state and, as a second value, a cancellation function."
  (let ((state (make-doh-query-state
                :message message
                :on-response on-response
                :on-error on-error))
        (conn nil)
        (poll-timer nil)
        (timeout-timer nil))
    (let ((connected
            (handler-case
                (setf conn (cl-pnet-quic:quic-client-connect
                            server port
                            :alpn '("h3")
                            :server-name (or hostname server)))
              (error (e)
                (%fail state e)
                nil))))
      (if (or (null connected) (null conn))
          (progn
            (unless (doh-query-state-delivered-p state)
              (%fail state
                     (make-condition 'simple-error
                                     :format-control
                                     "Failed to connect (QUIC)")))
            (values state (lambda () (%cancel state))))
          (progn
            (when (eq verify-mode :none)
              (setf (cl-pnet-quic:quic-connection-allow-untrusted conn) t))
            (when ca-certificates
              (setf (cl-pnet-quic:quic-connection-trust-store conn)
                    (if (listp ca-certificates)
                        ca-certificates
                        (list ca-certificates))))
            (labels ((cleanup ()
                       (when poll-timer
                         (let ((timer poll-timer))
                           (setf poll-timer nil)
                           (ignore-errors (cl-pnet:timer-stop timer))))
                       (when timeout-timer
                         (let ((timer timeout-timer))
                           (setf timeout-timer nil)
                           (ignore-errors (cl-pnet:timer-stop timer))))
                       (ignore-errors (cl-pnet-quic:quic-client-close conn)))
                     (send-request ()
                       (when (and (not (doh-query-state-delivered-p state))
                                  (member
                                   (cl-pnet-quic:quic-connection-state conn)
                                   '(:1rtt :confirmed)))
                         (when poll-timer
                           (let ((timer poll-timer))
                             (setf poll-timer nil)
                             (ignore-errors (cl-pnet:timer-stop timer))))
                         (let ((stream-id
                                 (cl-pnet-http3:h3-client-request
                                  conn "POST" path
                                  :headers
                                  (list (cons "content-type"
                                              "application/dns-message")
                                        (cons "accept"
                                              "application/dns-message"))
                                  :body (coerce message
                                                '(vector (unsigned-byte 8)))
                                  :callback
                                  (lambda (sid status headers body)
                                    (declare (ignore sid headers))
                                    (unless (doh-query-state-delivered-p state)
                                      (if (and status
                                               (>= status 200)
                                               (< status 300))
                                          (let ((body-bytes
                                                  (and body
                                                       (coerce
                                                        body
                                                        '(simple-array
                                                          (unsigned-byte 8)
                                                          (*))))))
                                            (if (and body-bytes
                                                     (plusp (length body-bytes)))
                                                (%deliver state body-bytes)
                                                (%fail
                                                 state
                                                 (make-condition
                                                  'simple-error
                                                  :format-control
                                                  "DoH H3 empty body"))))
                                          (%fail
                                           state
                                           (make-condition
                                            'simple-error
                                            :format-control
                                            "DoH H3 error: HTTP ~A"
                                            :format-arguments
                                            (list status)))))))))
                           (unless stream-id
                             (%fail
                              state
                              (make-condition
                               'simple-error
                               :format-control
                               "No stream available")))))))
              (setf (doh-query-state-cleanup state) #'cleanup
                    (doh-query-state-tls-client state) conn)
              (setf poll-timer
                    (cl-pnet:timer-start 0.01 0.01 #'send-request))
              (when (and timeout (plusp timeout)
                         (not (doh-query-state-delivered-p state)))
                (setf timeout-timer
                      (cl-pnet:timer-start
                       (coerce timeout 'double-float)
                       0
                       (lambda ()
                         (%fail state
                                (make-condition
                                 'simple-error
                                 :format-control
                                 "DoH H3 query timed out"))))))
              (values state (lambda () (%cancel state)))))))))

(defun dns-doh-query-sync-h3 (message &key server (port 443) (timeout 5)
                                           (path "/dns-query")
                                           (verify-mode :peer)
                                           (ca-certificates nil)
                                           (hostname nil))
  "Synchronous wrapper for H3."
  (let ((result nil) (err nil) (done nil))
    (dns-doh-query-h3 message :server server :port port :timeout timeout
                      :path path :verify-mode verify-mode
                      :ca-certificates ca-certificates :hostname hostname
                      :on-response (lambda (r) (setf result r done t))
                      :on-error (lambda (e) (setf err e done t)))
    (loop until done do (cl-pnet:event-loop-run-once))
    (if err (error err) result)))

(defun dns-doh-query-sync-h2 (message &key server (port 443) (timeout 5)
                                           (path "/dns-query")
                                           (verify-mode :peer)
                                           (ca-certificates nil)
                                           (hostname nil))
  "Synchronous wrapper for H2."
  (let ((result nil) (err nil) (done nil))
    (dns-doh-query-h2 message :server server :port port :timeout timeout
                      :path path :verify-mode verify-mode
                      :ca-certificates ca-certificates :hostname hostname
                      :on-response (lambda (r) (setf result r done t))
                      :on-error (lambda (e) (setf err e done t)))
    (loop until done do (cl-pnet:event-loop-run-once))
    (if err (error err) result)))

(defun dns-doh-query-sync (message &key server (port 443) (timeout 5)
                                       (path "/dns-query")
                                       (verify-mode :peer)
                                       (ca-certificates nil) (hostname nil)
                                       (protocol :h1))
  "Synchronous wrapper. PROTOCOL is :h1 (default, TLS/HTTP 1.1), :h2 or :h3."
  (case protocol
    (:h2 (dns-doh-query-sync-h2 message :server server :port port
                                :timeout timeout :path path
                                :verify-mode verify-mode
                                :ca-certificates ca-certificates
                                :hostname hostname))
    (:h3 (dns-doh-query-sync-h3 message :server server :port port
                                :timeout timeout :path path
                                :verify-mode verify-mode
                                :ca-certificates ca-certificates
                                :hostname hostname))
    (otherwise
     (let ((result nil) (err nil) (done nil))
       (dns-doh-query message :server server :port port :timeout timeout
                      :path path :verify-mode verify-mode
                      :ca-certificates ca-certificates :hostname hostname
                      :on-response (lambda (r) (setf result r done t))
                      :on-error (lambda (e) (setf err e done t)))
       (loop until done do (cl-pnet:event-loop-run-once))
       (if err (error err) result)))))

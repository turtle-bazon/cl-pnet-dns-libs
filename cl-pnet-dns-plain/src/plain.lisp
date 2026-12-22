(in-package #:cl-pnet-dns-plain)

;;; ============================================================
;;; Plain DNS: UDP (RFC 1035 4.2.1) and TCP (RFC 1035 4.2.2)
;;;
;;; Both paths are non-blocking. The UDP path registers a receive callback and
;;; sends one datagram; the TCP path connects asynchronously, writes the
;;; length-prefixed query, and accumulates until one complete message has
;;; arrived. The answer handed to the caller is the bare DNS message.
;;;
;;; A plain-DNS query (:UDP, the default) uses UDP first and retries over TCP
;;; when the response has the TC (truncated) bit set, as RFC 1123 6.1.3.2 and
;;; RFC 7766 6.2.3 require.  :TCP forces TCP from the start.
;;;
;;; This is the single plain-DNS transport implementation.  CL-PNET-DNS
;;; adapts it to the endpoint/transport registry.

(defun %append-octets (a b)
  (let ((out (make-array (+ (length a) (length b))
                         :element-type '(unsigned-byte 8))))
    (replace out a :start1 0)
    (replace out b :start1 (length a))
    out))

(defun %frame (query)
  (let* ((n (length query))
         (out (make-array (+ 2 n) :element-type '(unsigned-byte 8))))
    (setf (aref out 0) (ldb (byte 8 8) n)
          (aref out 1) (ldb (byte 8 0) n))
    (replace out query :start1 2)
    out))

(defun %unframe (buffer)
  (when (>= (length buffer) 2)
    (let ((n (+ (ash (aref buffer 0) 8) (aref buffer 1))))
      (when (>= (length buffer) (+ 2 n))
        (values (subseq buffer 2 (+ 2 n)) (+ 2 n))))))

(defstruct plain-query-state
  protocol
  socket
  message
  on-response
  on-error
  timer
  delivered-p)

(defun %close-state-socket (state)
  (let ((socket (plain-query-state-socket state)))
    (when socket
      (setf (plain-query-state-socket state) nil)
      (ignore-errors (cl-pnet:close-connection socket)))))

(defun %settle (state callback result)
  (unless (plain-query-state-delivered-p state)
    (setf (plain-query-state-delivered-p state) t)
    (let ((timer (plain-query-state-timer state)))
      (when timer
        (setf (plain-query-state-timer state) nil)
        (ignore-errors (cl-pnet:timer-stop timer))))
    (%close-state-socket state)
    (when callback
      (funcall callback result))))

(defun %deliver (state response)
  (%settle state (plain-query-state-on-response state) response))

(defun %fail (state condition)
  (%settle state (plain-query-state-on-error state) condition))

(defun %cancel (state)
  (%settle state nil nil))

(defun %dns-truncated-p (message)
  "True when the DNS response MESSAGE has the TC (truncated) bit set."
  (and (typep message '(vector (unsigned-byte 8)))
       (>= (length message) 12)
       (not (zerop (logand (aref message 2) #x02)))))

(defun %start-timeout (state timeout)
  (when (and timeout (plusp timeout)
             (not (plain-query-state-delivered-p state)))
    (setf (plain-query-state-timer state)
          (cl-pnet:timer-start
           (coerce timeout 'double-float)
           0
           (lambda ()
             (%fail state
                    (make-condition 'simple-error
                                    :format-control "DNS query timed out")))))))

(defun %start-tcp (state server port)
  (let ((buffer (make-array 0 :element-type '(unsigned-byte 8))))
    (labels ((on-read (data)
               (unless (plain-query-state-delivered-p state)
                 (if (null data)
                     (%fail state
                            (make-condition 'simple-error
                                            :format-control
                                            "DNS TCP connection closed before answer"))
                     (progn
                       (setf buffer (%append-octets buffer data))
                       (multiple-value-bind (message consumed)
                           (%unframe buffer)
                         (declare (ignore consumed))
                         (when message
                           (%deliver state message))))))))
      (let ((connecting
              (cl-pnet:tcp-connect
               server port
               :on-connect (lambda (conn)
                             (if (plain-query-state-delivered-p state)
                                 (ignore-errors (cl-pnet:tcp-close conn))
                                 (progn
                                   (setf (plain-query-state-socket state) conn)
                                   (cl-pnet:tcp-read conn #'on-read)
                                   (cl-pnet:send-data
                                    conn (%frame (plain-query-state-message state))))))
               :on-error (lambda (err)
                           (unless (plain-query-state-delivered-p state)
                             (%fail state err))))))
        (unless (plain-query-state-delivered-p state)
          (setf (plain-query-state-socket state) connecting))))))

(defun %start-udp (state server port)
  ;; The socket's address family must match the resolver literal, so an IPv6
  ;; server gets an IPv6 wildcard local address and IPv4 keeps 0.0.0.0.
  (let ((local-address (if (and (stringp server)
                                (find #\: server))
                           "::"
                           "0.0.0.0")))
    (let ((socket (cl-pnet:make-udp-client local-address 0)))
      (setf (plain-query-state-socket state) socket)
      (if (null socket)
          (%fail state
                 (make-condition 'simple-error
                                 :format-control "Failed to create UDP socket"))
          (progn
            (cl-pnet:recv-data
             socket
             (lambda (data address)
               (declare (ignore address))
               ;; DATA is the socket's borrowed read array. Ignore stale work
               ;; from a socket this query already replaced or closed.
               (when (and (eq socket (plain-query-state-socket state))
                          (not (plain-query-state-delivered-p state)))
                 (let ((response (copy-seq data)))
                   (if (%dns-truncated-p response)
                       ;; RFC 1123 / RFC 7766: a truncated UDP answer must be
                       ;; retried over TCP, not handed to the caller.
                       (progn
                         (setf (plain-query-state-protocol state) :tcp)
                         (%close-state-socket state)
                         (%start-tcp state server port))
                       (%deliver state response)))))
             :buffer-size 65535)
            (cl-pnet:send-to
             socket
             (plain-query-state-message state)
             (list :address server :port port)
             :on-error (lambda (err)
                         (when (eq socket (plain-query-state-socket state))
                           (%fail state err)))))))))

(defun dns-plain-query (message &key server (port 53) (timeout 5)
                                    on-response on-error (protocol :udp))
  "Send a DNS MESSAGE (octet vector) to SERVER:PORT. Calls ON-RESPONSE with
the response octet vector, or ON-ERROR with a condition. PROTOCOL is :UDP or :TCP;
:UDP (the default) uses UDP and retries over TCP when the response is truncated
\(TC bit), while :TCP uses TCP directly. Returns the query state and, as a
second value, a cancellation function."
  (let ((state (make-plain-query-state
                :protocol protocol
                :message message
                :on-response on-response
                :on-error on-error)))
    (ecase protocol
      (:udp (%start-udp state server port))
      (:tcp (%start-tcp state server port)))
    (%start-timeout state timeout)
    (values state (lambda () (%cancel state)))))

(defun dns-plain-query-sync (message &key server (port 53) (timeout 5)
                                        (protocol :udp))
  "Synchronous wrapper. Blocks until response or error."
  (let ((result nil) (err nil) (done nil))
    (dns-plain-query message :server server :port port :timeout timeout
                     :protocol protocol
                     :on-response (lambda (r) (setf result r done t))
                     :on-error (lambda (e) (setf err e done t)))
    (loop until done do (cl-pnet:event-loop-run-once))
    (if err
        (error err)
        result)))

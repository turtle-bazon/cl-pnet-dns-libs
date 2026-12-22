(in-package #:cl-user)

(defpackage #:cl-pnet-dns-plain-tests
  (:use #:cl #:fiveam #:cl-pnet-dns-plain #:cl-pnet-dns))

(in-package #:cl-pnet-dns-plain-tests)

(def-suite plain-test-suite :description "Plain DNS transport tests")
(in-suite plain-test-suite)

(test dns-plain-query-function-exists
  "dns-plain-query is defined."
  (is (fboundp 'dns-plain-query)))

(test dns-plain-query-sync-function-exists
  "dns-plain-query-sync is defined."
  (is (fboundp 'dns-plain-query-sync)))

(test build-and-send-query
  "Build a DNS query and send it (smoke, no network assertion)."
  (let ((msg (cl-pnet-dns:make-dns-query "example.com" :type cl-pnet-dns:+dns-type-a+)))
    (let ((bytes (cl-pnet-dns:encode-dns-message msg)))
      (is (plusp (length bytes))))))

(defun %pump-until (pred &key (timeout 5.0))
  (let ((deadline (+ (get-internal-real-time)
                     (* timeout internal-time-units-per-second))))
    (loop until (or (funcall pred)
                    (> (get-internal-real-time) deadline))
          do (cl-pnet:event-loop-run-once))
    (funcall pred)))

(defun %t-frame (message)
  (let* ((n (length message))
         (out (make-array (+ 2 n) :element-type '(unsigned-byte 8))))
    (setf (aref out 0) (ldb (byte 8 8) n)
          (aref out 1) (ldb (byte 8 0) n))
    (replace out message :start1 2)
    out))

(defun %t-append (a b)
  (let ((out (make-array (+ (length a) (length b))
                         :element-type '(unsigned-byte 8))))
    (replace out a :start1 0)
    (replace out b :start1 (length a))
    out))

(defun %t-unframe (buffer)
  (when (>= (length buffer) 2)
    (let ((n (+ (ash (aref buffer 0) 8) (aref buffer 1))))
      (when (>= (length buffer) (+ 2 n))
        (subseq buffer 2 (+ 2 n))))))

(test plain-dns-udp-loopback-roundtrip
  "End-to-end UDP DNS query/response over loopback using cl-pnet-dns-plain."
  (let* ((server (cl-pnet:make-udp-socket "127.0.0.1" 0))
         (port (and server (cl-pnet:socket-bound-port server)))
         (response-msg nil)
         (error-msg nil)
         (done nil)
         (server-done nil))
    (unwind-protect
         (progn
           (is (not (null server)))
           (is (and (integerp port) (> port 0)))
           (cl-pnet:recv-data
            server
            (lambda (data peer)
              (handler-case
                  (let* ((query (cl-pnet-dns:decode-dns-message data))
                         (id (cl-pnet-dns:dns-message-id query))
                         (q (first (cl-pnet-dns:dns-message-questions query)))
                         (name (and q (cl-pnet-dns:dns-question-name q)))
                         (resp (cl-pnet-dns:make-dns-message
                                :id id :flags #x8180
                                :questions (and q (list q))
                                :answers (list (cl-pnet-dns:make-dns-rr
                                                :name (or name "example.test")
                                                :type cl-pnet-dns:+dns-type-a+
                                                :class 1 :ttl 123
                                                :rdata (vector 93 184 216 34))))))
                    (cl-pnet:send-to server (cl-pnet-dns:encode-dns-message resp) peer)
                    (setf server-done t))
                (error (e)
                  (setf error-msg e done t server-done t)))))
           (let ((query (cl-pnet-dns:make-dns-query "example.test" :type cl-pnet-dns:+dns-type-a+)))
             (cl-pnet-dns-plain:dns-plain-query
              (cl-pnet-dns:encode-dns-message query)
              :server "127.0.0.1" :port port :timeout 3
              :on-response (lambda (bytes)
                             (setf response-msg (cl-pnet-dns:decode-dns-message bytes)
                                     done t))
              :on-error (lambda (e) (setf error-msg e done t))))
           (is-true (%pump-until (lambda () (and done server-done)) :timeout 5.0))
           (is-false error-msg)
           (is (not (null response-msg)))
           (let* ((addrs (cl-pnet-dns:extract-addresses response-msg))
                  (addr (first addrs)))
             (is (= 1 (length addrs)))
             (is (equalp #(93 184 216 34) addr))))
      (when server (ignore-errors (cl-pnet:close-udp-socket server))))))

(test plain-dns-udp-truncation-retries-over-tcp
  "A UDP response with TC set is retried over TCP and the TCP answer is delivered."
  (let* ((udp (cl-pnet:make-udp-socket "127.0.0.1" 0))
         (port (and udp (cl-pnet:socket-bound-port udp)))
         (listener nil)
         (udp-hits 0)
         (tcp-hits 0)
         (buffers (make-hash-table :test 'eq))
         (conns nil)
         (done nil)
         (response-msg nil)
         (error-msg nil))
    (unwind-protect
         (progn
           (is (not (null udp)))
           (is (and (integerp port) (> port 0)))
           (setf listener
                 (and port
                      (cl-pnet:make-tcp-listener
                       "127.0.0.1" port
                       :read-cb
                       (lambda (conn data)
                         (unless (member conn conns :test #'eq)
                           (push conn conns))
                         (when data
                           (let ((buffer (%t-append
                                          (or (gethash conn buffers)
                                              (make-array
                                               0 :element-type
                                               '(unsigned-byte 8)))
                                          data)))
                             (let ((query (%t-unframe buffer)))
                               (if (null query)
                                   (setf (gethash conn buffers) buffer)
                                   (progn
                                     (remhash conn buffers)
                                     (incf tcp-hits)
                                     (let* ((q (cl-pnet-dns:decode-dns-message
                                                query))
                                            (id (cl-pnet-dns:dns-message-id q))
                                            (question
                                             (first
                                              (cl-pnet-dns:dns-message-questions
                                               q)))
                                            (resp
                                             (cl-pnet-dns:make-dns-message
                                              :id id :flags #x8180
                                              :questions
                                              (and question (list question))
                                              :answers
                                              (list
                                               (cl-pnet-dns:make-dns-rr
                                                :name "truncated.test"
                                                :type cl-pnet-dns:+dns-type-a+
                                                :class 1 :ttl 60
                                                :rdata (vector 203 0 113 7))))))
                                       (cl-pnet:send-data
                                        conn
                                        (%t-frame
                                         (cl-pnet-dns:encode-dns-message
                                          resp))))))))))
                       :on-error (lambda (e)
                                   (setf error-msg e done t)))))
           (is (not (null listener)))
           (cl-pnet:recv-data
            udp
            (lambda (data peer)
              (incf udp-hits)
              (let* ((query (cl-pnet-dns:decode-dns-message data))
                     (id (cl-pnet-dns:dns-message-id query))
                     (resp (cl-pnet-dns:make-dns-message
                            :id id
                            ;; QR + RD + RA + TC: a truncated response.
                            :flags #x8380
                            :questions
                            (cl-pnet-dns:dns-message-questions query))))
                (cl-pnet:send-to udp
                                 (cl-pnet-dns:encode-dns-message resp)
                                 peer))))
           ;; No :PROTOCOL: the standard plain-DNS default must choose UDP
           ;; first and retry over TCP itself when the TC bit is set.
           (let ((endpoint (cl-pnet-dns:make-dns-endpoint
                            :host "127.0.0.1" :port port :timeout 3)))
             (cl-pnet-dns:dns-query-async
              endpoint
              (cl-pnet-dns:encode-dns-message
               (cl-pnet-dns:make-dns-query
                "truncated.test" :type cl-pnet-dns:+dns-type-a+))
              :on-answer (lambda (bytes)
                           (setf response-msg
                                 (cl-pnet-dns:decode-dns-message bytes)
                                 done t))
              :on-error (lambda (e)
                          (setf error-msg e done t))))
           (is-true (%pump-until (lambda () done) :timeout 5.0))
           (is-false error-msg)
           (is (not (null response-msg)))
           (is (= 1 udp-hits))
           (is (= 1 tcp-hits))
           (let* ((addrs (cl-pnet-dns:extract-addresses response-msg))
                  (addr (first addrs)))
             (is (= 1 (length addrs)))
             (is (equalp #(203 0 113 7) addr))))
      (when listener
        (ignore-errors (cl-pnet:tcp-listen-close listener)))
      (dolist (conn conns)
        (ignore-errors (cl-pnet:tcp-close conn)))
      (when udp
        (ignore-errors (cl-pnet:close-udp-socket udp))))))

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

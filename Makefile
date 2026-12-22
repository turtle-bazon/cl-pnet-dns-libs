LISP            ?= sbcl
QUICKLISP_SETUP ?= $(HOME)/quicklisp/setup.lisp
# Disable Quicklisp's local-projects searcher: tests resolve systems from the
# checkout and dists, and ECL on Windows returns NIL for file-write-date on a
# directory, which breaks the local-projects index freshness check.
QL_INIT = --load "$(QUICKLISP_SETUP)" --eval '(setf ql:*local-project-directories* nil)'
# Use the shell so a Lisp path containing spaces is not split by notdir.
LISP_NAME       := $(shell basename "$(LISP)")

# The helper selects PNET_BACKEND/SSL_BACKEND before cl-pnet is compiled and
# registers this checkout with ASDF's source registry.
ifneq (,$(filter sbcl sbcl.exe,$(LISP_NAME)))
LISP_BATCH_FLAGS ?= --non-interactive
LISP_HEAP_FLAGS  ?= --dynamic-space-size 4096
else ifneq (,$(filter ecl ecl.exe,$(LISP_NAME)))
LISP_BATCH_FLAGS ?= --norc
LISP_HEAP_FLAGS  ?=
else ifneq (,$(filter ccl lx86cl lx86cl64 lx86cl64.exe lx86cl.exe wx86cl wx86cl64 wx86cl64.exe wx86cl.exe darm64cl,$(LISP_NAME)))
# Kernel binaries carry their image beside themselves; the FreeBSD/Homebrew
# `ccl` wrapper sets its own image directory.
ifneq (,$(filter lx86cl lx86cl64 lx86cl64.exe lx86cl.exe wx86cl wx86cl64 wx86cl64.exe wx86cl.exe darm64cl,$(LISP_NAME)))
CCL_DEFAULT_DIRECTORY ?= $(dir $(abspath $(LISP)))
export CCL_DEFAULT_DIRECTORY
endif
LISP_BATCH_FLAGS ?= -n --batch
LISP_HEAP_FLAGS  ?=
else
LISP_BATCH_FLAGS ?= --non-interactive
LISP_HEAP_FLAGS  ?=
endif

LISP_FLAGS ?= $(LISP_HEAP_FLAGS)

PNET_BACKEND ?= puma
SSL_BACKEND ?= lisp
export PNET_BACKEND SSL_BACKEND

BUILD_DIR ?= $(CURDIR)/build
FASL_CACHE ?= $(BUILD_DIR)/fasl/$(PNET_BACKEND)-$(SSL_BACKEND)
ASDF_OUTPUT_TRANSLATIONS := (:output-translations (t ("$(FASL_CACHE)/" :implementation :**/ :*.*.*)) :ignore-inherited-configuration)
export ASDF_OUTPUT_TRANSLATIONS

CL_PNET_ROOT ?= $(CURDIR)
export CL_PNET_ROOT

# Load the pnet test helper first: it selects PNET_BACKEND/SSL_BACKEND before
# cl-pnet is compiled and registers this checkout with ASDF's source registry.
RUN = "$(LISP)" $(LISP_FLAGS) $(LISP_BATCH_FLAGS) \
      $(QL_INIT) \
      --load tests/pnet-backend.lisp

.DEFAULT_GOAL := test

.PHONY: test test-dns test-plain test-dot test-doq test-doh clean-cache clean

test: test-dns test-plain test-dot test-doq test-doh

clean-cache:
	rm -rf "$(FASL_CACHE)"

clean:
	rm -rf "$(BUILD_DIR)"

test-dns:
	$(RUN) --eval '(ql:quickload :cl-pnet-dns-tests)' \
	  --eval '(asdf:test-system :cl-pnet-dns-tests)' \
	  --eval '(uiop:quit 0)'

test-plain:
	$(RUN) --eval '(ql:quickload :cl-pnet-dns-plain-tests)' \
	  --eval '(asdf:test-system :cl-pnet-dns-plain-tests)' \
	  --eval '(uiop:quit 0)'

test-dot:
	$(RUN) --eval '(ql:quickload :cl-pnet-dns-dot-tests)' \
	  --eval '(asdf:test-system :cl-pnet-dns-dot-tests)' \
	  --eval '(uiop:quit 0)'

test-doq:
	$(RUN) --eval '(ql:quickload :cl-pnet-dns-doq-tests)' \
	  --eval '(asdf:test-system :cl-pnet-dns-doq-tests)' \
	  --eval '(uiop:quit 0)'

test-doh:
	$(RUN) --eval '(ql:quickload :cl-pnet-dns-doh-tests)' \
	  --eval '(asdf:test-system :cl-pnet-dns-doh-tests)' \
	  --eval '(uiop:quit 0)'

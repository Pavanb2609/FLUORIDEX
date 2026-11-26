CC      = gcc
CFLAGS  = -Wall -Wextra -Wno-unused-parameter -std=c11 -I include
LDFLAGS =
ASAN    = -fsanitize=address -fno-omit-frame-pointer -DENABLE_DANGEROUS_MEMCPY

BUILDDIR = build

VULN_SRC   = src/build_read_multi_rsp_vulnerable.c
PATCH_SRC  = src/build_read_multi_rsp_patched.c

TESTS = test_cve_2023_40129 test_cve_2023_35673 test_regression

.PHONY: all asan test test-asan clean

all: $(addprefix $(BUILDDIR)/,$(TESTS))

asan: $(addprefix $(BUILDDIR)/,$(addsuffix _asan,$(TESTS)))

$(BUILDDIR):
	mkdir -p $(BUILDDIR)

# --- Normal builds (arithmetic checks only, no dangerous memcpy) ---

$(BUILDDIR)/test_cve_2023_40129: src/test_cve_2023_40129.c $(VULN_SRC) $(PATCH_SRC) | $(BUILDDIR)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

$(BUILDDIR)/test_cve_2023_35673: src/test_cve_2023_35673.c $(PATCH_SRC) | $(BUILDDIR)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

$(BUILDDIR)/test_regression: src/test_regression.c $(VULN_SRC) $(PATCH_SRC) | $(BUILDDIR)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

# --- ASan builds (ENABLE_DANGEROUS_MEMCPY — detects actual heap overflows) ---

$(BUILDDIR)/test_cve_2023_40129_asan: src/test_cve_2023_40129.c $(VULN_SRC) $(PATCH_SRC) | $(BUILDDIR)
	$(CC) $(CFLAGS) $(ASAN) -o $@ $^ $(LDFLAGS)

$(BUILDDIR)/test_cve_2023_35673_asan: src/test_cve_2023_35673.c $(PATCH_SRC) | $(BUILDDIR)
	$(CC) $(CFLAGS) $(ASAN) -o $@ $^ $(LDFLAGS)

$(BUILDDIR)/test_regression_asan: src/test_regression.c $(VULN_SRC) $(PATCH_SRC) | $(BUILDDIR)
	$(CC) $(CFLAGS) $(ASAN) -o $@ $^ $(LDFLAGS)

# --- Test targets ---

test: all
	@echo "========================================"
	@echo "  Running tests (safe mode)"
	@echo "========================================"
	@failed=0; \
	for t in $(TESTS); do \
		echo ""; \
		echo ">> $(BUILDDIR)/$$t"; \
		$(BUILDDIR)/$$t || failed=$$((failed + 1)); \
	done; \
	echo ""; \
	echo "========================================"; \
	if [ $$failed -eq 0 ]; then \
		echo "  All test suites passed."; \
	else \
		echo "  $$failed test suite(s) had failures."; \
	fi; \
	echo "========================================"; \
	exit $$failed

test-asan: asan
	@echo "========================================"
	@echo "  Running tests (ASan + dangerous memcpy)"
	@echo "  Expect ASan to report heap-buffer-overflow"
	@echo "  for the VULNERABLE code path."
	@echo "========================================"
	@for t in $(TESTS); do \
		echo ""; \
		echo ">> $(BUILDDIR)/$${t}_asan"; \
		$(BUILDDIR)/$${t}_asan || true; \
	done; \
	echo ""; \
	echo "========================================"
	@echo "  ASan run complete."
	@echo "========================================"

clean:
	rm -rf $(BUILDDIR)

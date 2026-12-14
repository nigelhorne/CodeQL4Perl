PERL ?= perl
DEMO_DB ?= /tmp/codeql4perl-demo

.PHONY: all test demo sarif check-copies clean

all: test

test:
	prove -Ilib t

# Every repository that copied .github/workflows/codeql4perl.yml must carry
# the current file; name the checkouts here, or let it read the ones beside
# this repository.
check-copies:
	$(PERL) tools/check-workflow-copies

demo:
	$(PERL) -Ilib bin/codeql4perl database create $(DEMO_DB) --source-root t/fixtures --overwrite
	$(PERL) -Ilib bin/codeql4perl database analyze $(DEMO_DB)

sarif:
	$(PERL) -Ilib bin/codeql4perl database create $(DEMO_DB) --source-root t/fixtures --overwrite --quiet
	$(PERL) -Ilib bin/codeql4perl database analyze $(DEMO_DB) --format sarif -o results.sarif

clean:
	rm -rf $(DEMO_DB) results.sarif

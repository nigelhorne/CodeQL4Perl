PERL ?= perl
DEMO_DB ?= /tmp/codeql4perl-demo

.PHONY: all test demo sarif clean

all: test

test:
	prove -Ilib t

demo:
	$(PERL) -Ilib bin/codeql4perl database create $(DEMO_DB) --source-root t/fixtures --overwrite
	$(PERL) -Ilib bin/codeql4perl database analyze $(DEMO_DB)

sarif:
	$(PERL) -Ilib bin/codeql4perl database create $(DEMO_DB) --source-root t/fixtures --overwrite --quiet
	$(PERL) -Ilib bin/codeql4perl database analyze $(DEMO_DB) --format sarif -o results.sarif

clean:
	rm -rf $(DEMO_DB) results.sarif

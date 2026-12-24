.PHONY: test sanitize deb assets clean
SI_HOST_CC ?= /usr/bin/cc
test:
	env PATH=/usr/bin:/bin $(MAKE) -C tests test CC=$(SI_HOST_CC)
sanitize:
	env PATH=/usr/bin:/bin $(MAKE) -C tests sanitize CC=$(SI_HOST_CC)
deb:
	meow build release
assets:
	meow build icons-home launch-main power glyphs-check
clean:
	meow clean
	rm -rf build/host build/asan build/ios build/package-stage resources/generated

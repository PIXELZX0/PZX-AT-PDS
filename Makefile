PREFIX ?= $(shell brew --prefix 2>/dev/null || echo /usr/local)
CFLAGS ?= -O2 -Wall -Wextra -std=c11 -D_DEFAULT_SOURCE
CFLAGS += -I$(PREFIX)/include -I$(PREFIX)/opt/openssl/include
LDFLAGS += -L$(PREFIX)/lib -L$(PREFIX)/opt/openssl/lib

OBJS = $(patsubst src/%.c,build/%.o,$(wildcard src/*.c))

all: pds pdsadmin

pds: $(OBJS)
	$(CC) $(LDFLAGS) -o $@ $^ -lmicrohttpd -lcjson -lcurl -lcrypto -lsqlite3 -lm

# hidden: short names like `put` or `sign` must not shadow symbols in shared libraries
build/%.o: src/%.c | build
	$(CC) $(CFLAGS) -fvisibility=hidden -MMD -MP -c -o $@ $<

build:
	mkdir -p $@

pdsadmin: LDLIBS = -lcjson -lcurl
pdsadmin: pdsadmin.c

test: all
	./test.sh

clean:
	rm -rf build
	rm -f pds pdsadmin pds.sqlite*

-include $(OBJS:.o=.d)

.PHONY: all test clean

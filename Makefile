CC = gcc
CFLAGS = -g -Wall -I. $(shell pkg-config --cflags sqlite3 openssl 2>/dev/null)
LDFLAGS = -g
LDLIBS = $(shell pkg-config --libs sqlite3 openssl 2>/dev/null)
ifeq ($(LDLIBS),)
LDLIBS = -lcrypto -lsqlite3
endif

INCLUDE_VALGRIND ?= 0

.PHONY: all install clean

all: pwdmngr

install:
	@set -e; \
	. /etc/os-release; \
	case "$$ID" in \
		fedora) sudo -A dnf install -y gcc make pkgconf-pkg-config sqlite sqlite-devel openssl-devel $(if $(filter 1 true yes,$(INCLUDE_VALGRIND)),valgrind,) ;; \
		ubuntu|debian) sudo -A apt-get update && sudo -A apt-get install -y build-essential pkg-config sqlite3 libsqlite3-dev libssl-dev $(if $(filter 1 true yes,$(INCLUDE_VALGRIND)),valgrind,) ;; \
		arch) sudo -A pacman -S --needed gcc make pkgconf sqlite openssl $(if $(filter 1 true yes,$(INCLUDE_VALGRIND)),valgrind,) ;; \
		opensuse*|sles) sudo -A zypper install -y gcc make pkg-config sqlite3-devel libopenssl-devel $(if $(filter 1 true yes,$(INCLUDE_VALGRIND)),valgrind,) ;; \
		*) echo "Unsupported Linux distribution: $$ID" >&2; exit 1 ;; \
	esac; \
	if [ ! -f pwdmngr.db ]; then sqlite3 pwdmngr.db < database.sql; fi

pwdmngr: main.o database.o helper.o application.o account.o user.o
	$(CC) -o $@ $^ $(LDFLAGS) $(LDLIBS)

%.o: %.c
	$(CC) $(CFLAGS) -c -o $@ $<

clean:
	rm -f *.o main pwdmngr

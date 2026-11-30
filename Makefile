CC = gcc
CFLAGS = -g -Wall -I. $(shell pkg-config --cflags sqlite3 openssl 2>/dev/null)
LDFLAGS = -g
LDLIBS = $(shell pkg-config --libs sqlite3 openssl 2>/dev/null)
ifeq ($(LDLIBS),)
LDLIBS = -lcrypto -lsqlite3
endif

INCLUDE_VALGRIND ?= 0

SOURCES = main.c database.c helper.c application.c account.c user.c generator.c

.PHONY: all install clean valgrind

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

pwdmngr: $(SOURCES) database.h application.h generator.h helper.h account.h user.h
	$(CC) $(CFLAGS) $(SOURCES) -o $@ $(LDFLAGS) $(LDLIBS)

valgrind: pwdmngr
	valgrind --leak-check=full --show-leak-kinds=all --track-origins=yes --verbose --log-file=valgrind.log ./pwdmngr

clean:
	rm -f pwdmngr valgrind.log

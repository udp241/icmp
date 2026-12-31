CC = gcc
CFLAGS = -O2 -s

ifneq ($(OS),Windows_NT)
ifneq ($(findstring mingw,$(CC)),)
OS = Windows_NT
endif
endif

ifeq ($(OS),Windows_NT)
BIN = icmp.exe
RES = icmp.res
LIBS = -static -liphlpapi -lws2_32
WINDRES = $(if $(findstring mingw,$(CC)),$(subst gcc,windres,$(CC)),windres)
RM = cmd /c del
else
BIN = icmp
endif

$(BIN): icmp.c $(RES)
	$(CC) $(CFLAGS) $< $(RES) -o $@ $(LIBS)

icmp.res: icmp.rc res/icmp.ico
	$(WINDRES) $< -O coff -o $@

clean:
	$(RM) $(BIN) $(RES)

.PHONY: clean

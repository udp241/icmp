CC = gcc
CFLAGS = -O2 -s

ifeq ($(OS),Windows_NT)
BIN = icmp.exe
LIBS = -static -liphlpapi -lws2_32
RM = cmd /c del
else
BIN = icmp
endif

$(BIN): icmp.c
	$(CC) $(CFLAGS) $< -o $@ $(LIBS)

clean:
	$(RM) $(BIN)

.PHONY: clean

SRC = src/pgrep.c
OBJS = $(patsubst src/%.c, dist/%.o, $(SRC))
CC_x86 := i686-w64-mingw32-gcc
CC_x64 := x86_64-w64-mingw32-gcc
STRIP_x86 := i686-w64-mingw32-strip
STRIP_x64 := x86_64-w64-mingw32-strip
CFLAGS := -masm=intel

all: $(OBJS)

dist/%.o: src/%.c
	$(CC_x64) $(CFLAGS) -o dist/$*.x64.o -c $<
	$(STRIP_x64) --strip-unneeded dist/$*.x64.o

	$(CC_x86) $(CFLAGS) -o dist/$*.x86.o -DWOW64 -fno-leading-underscore -c $<
	$(STRIP_x86) --strip-unneeded dist/$*.x86.o

clean:
	rm dist/*.o

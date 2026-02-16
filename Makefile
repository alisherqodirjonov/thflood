CC = gcc
CFLAGS = -Wall -O3 -march=native -flto -pthread
LDFLAGS = -pthread

TARGET = tcp_tester
SRCS = main.c args.c init.c thf.c help.c
OBJS = $(SRCS:.c=.o)

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -f $(TARGET) $(OBJS)

.PHONY: all clean
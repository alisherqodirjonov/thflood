# Variables
CC = gcc
CFLAGS = -Wall -g
TARGET = my_program
SRCS = main.c args.c help.c
OBJS = $(SRCS:.c=.o)

# Default target (make)
all: $(TARGET)

# Link the binary
$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $(TARGET) $(OBJS)

# Compile source files into object files
%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

# Run the binary (make run)
run: $(TARGET)
	./$(TARGET)

# Run with GDB (make run_gdb)
run_gdb: $(TARGET)
	gdb ./$(TARGET)

# Clean up build files
clean:
	rm -f $(OBJS) $(TARGET)
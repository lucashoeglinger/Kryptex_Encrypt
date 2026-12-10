# Define the C++ compiler
CXX = g++

# Libraries
LDLIBS = -lcrypto

# Debug build flags (-I. resolves crypto/, mesh/, vault/)
CXXFLAGS = -std=c++23 -Wall -Wextra -g -I.

# Release build flags
RELEASE_FLAGS = -std=c++23 -Wall -Wextra -O2 -DNDEBUG -I.

# Executable names
DEBUG_TARGET = main_debug
RELEASE_TARGET = main_release

# Recursive file finder
SRCDIR = .
rwildcard = $(foreach directory,$(wildcard $(1)/*),$(call rwildcard,$(directory),$(2))) $(wildcard $(1)/$(2))

# Find all headers and .cpp files across crypto/, mesh/, vault/, and root
HEADERS = $(call rwildcard,$(SRCDIR),*.h)
ALL_SRCS = $(call rwildcard,$(SRCDIR),*.cpp)
SRCS = $(filter-out ./main.cpp main.cpp, $(ALL_SRCS))
SRCS_MAIN = $(SRCDIR)/main.cpp $(SRCS)

# ===================== TARGETS =====================

# Default target: build debug and release
all: debug release

# Debug target: build the main program in debug mode
debug: $(DEBUG_TARGET)

# Compile main program in debug mode
$(DEBUG_TARGET): $(SRCS_MAIN) $(HEADERS)
	$(CXX) $(CXXFLAGS) $(SRCS_MAIN) $(LDLIBS) -o $(DEBUG_TARGET)

# Release target: optimized build for main program
release: $(RELEASE_TARGET)

# Compile optimized main program
$(RELEASE_TARGET): $(SRCS_MAIN) $(HEADERS)
	$(CXX) $(RELEASE_FLAGS) $(SRCS_MAIN) $(LDLIBS) -o $(RELEASE_TARGET)

# Clean up
clean:
	rm -f $(RELEASE_TARGET) $(DEBUG_TARGET)

.PHONY: all clean debug release
# varibles
CC:= cc
LIBS:= -lcurl -lpthread -lncursesw

PROG_NAME:= tonet
SRC_DIR:= src
SRC_FILES:= $(wildcard $(SRC_DIR)/*.c)
SRC_INSTALL:= /usr/local/bin

$(PROG_NAME): $(SRC_FILES)
	$(CC) $^ -o $@ $(LIBS)

install: $(PROG_NAME)
	sudo install -m 755 $(PROG_NAME) $(SRC_INSTALL)

clean: $(PROG_NAME)
	rm -f $(PROG_NAME)

uninstall: $(PROG_NAME)
	rm -f $(SRC_INSTALL)/$(PROG_NAME)


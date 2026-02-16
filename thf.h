#ifndef THF_H
#define THF_H

#include "init.h"
#include "args.h"

void* syn_sender_thread(void *arg);
void* ack_responder_thread(void *arg);

#endif
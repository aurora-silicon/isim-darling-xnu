#ifndef LINUX_KQUEUE_H
#define LINUX_KQUEUE_H

long sys_kqueue(void);

int kqueue_close(int fd);
void kqueue_closed_fd(int fd);
void kqueue_atfork(void);
void wq_qos_closed_fd(int fd); // x86Sim: kevent_qos.c
void wq_qos_atfork_child(void);

#endif // LINUX_KQUEUE_H

/* ABA (#283): a lock-free stack that is wrong in the classic way.
 *
 *   aba N     two threads pop nodes and push them back, N rounds each
 *
 * pop reads the top node and its successor, then swings the top with a
 * compare-and-swap. If another thread, in between, pops that node and the
 * next one and pushes the first back, the top is the same node again, the
 * swap succeeds, and the successor it installs is a node the other thread
 * still holds. The window is three instructions wide.
 *
 * Every node has an owner while it is off the stack, so a node held twice is
 * noticed at once, and the program aborts. */

#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define NODES 4

typedef struct node {
    struct node* next;
    long         owner;                 /* 0: on the stack */
} node_t;

static node_t  g_nodes[NODES];
node_t* volatile g_top;
static long    g_rounds;

static node_t* pop(long me) {
    node_t* old;
    node_t* next;
    do {
        old = g_top;
        if (!old) return 0;
        next = old->next;
    } while (!__sync_bool_compare_and_swap(&g_top, old, next));     /* no tag: ABA */
    long before = __atomic_exchange_n(&old->owner, me, __ATOMIC_SEQ_CST);
    if (before) {
        printf("aba: node %d popped by thread %ld while thread %ld holds it\n", (int)(old - g_nodes), me, before);
        fflush(stdout);
        abort();
    }
    return old;
}

static void push(node_t* n) {
    __atomic_store_n(&n->owner, 0, __ATOMIC_SEQ_CST);
    node_t* old;
    do {
        old = g_top;
        n->next = old;
    } while (!__sync_bool_compare_and_swap(&g_top, old, n));
}

static void* one(void* arg) {
    (void)arg;
    for (long i = 0; i < g_rounds; i++) {
        node_t* a = pop(1);
        for (volatile int k = 0; k < 20; k++) {}
        if (a) push(a);
    }
    return 0;
}

static void* two(void* arg) {
    (void)arg;
    for (long i = 0; i < g_rounds; i++) {
        node_t* a = pop(2);
        node_t* b = pop(2);
        if (a) push(a);
        for (volatile int k = 0; k < 20; k++) {}
        if (b) push(b);
    }
    return 0;
}

int main(int argc, char** argv) {
    g_rounds = argc > 1 ? atol(argv[1]) : 1000;
    for (int i = 0; i < NODES; i++) push(&g_nodes[i]);
    pthread_t t[2];
    pthread_create(&t[0], 0, one, 0);
    pthread_create(&t[1], 0, two, 0);
    pthread_join(t[0], 0);
    pthread_join(t[1], 0);
    printf("aba: %ld rounds each, no node was held twice\n", g_rounds);
    return 0;
}

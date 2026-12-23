# CPython under recording (#282): threads, asyncio on epoll, hash
# randomisation, random, signals, subprocess-free I/O, and exceptions.
import asyncio, json, os, random, signal, threading, time, uuid

hits = []
signal.signal(signal.SIGUSR1, lambda *_: hits.append(1))
total, lock = [0], threading.Lock()


def work(k):
    for i in range(300):
        with lock:
            total[0] += i * k


ts = [threading.Thread(target=work, args=(k,)) for k in range(1, 5)]
[t.start() for t in ts]
[t.join() for t in ts]


async def ping(q, n):
    for i in range(n):
        await asyncio.sleep(0.0005)
        await q.put(i)


async def main():
    q = asyncio.Queue()
    p = asyncio.create_task(ping(q, 10))
    got = [await q.get() for _ in range(10)]
    await p
    return sum(got)


loop_sum = asyncio.run(main())
os.kill(os.getpid(), signal.SIGUSR1)
t0 = time.monotonic()
time.sleep(0.002)
names = {f"n{random.randrange(10**6)}": random.random() for _ in range(500)}
with open("/tmp/py.json", "w") as f:
    json.dump(names, f)
with open("/tmp/py.json") as f:
    same = json.load(f) == names
print(f"python: total {total[0]}, asyncio {loop_sum}, signals {len(hits)}, slept {time.monotonic() - t0 >= 0.002}, "
      f"json {same}, set order {list({'a', 'b', 'c', 'd'})}, {uuid.uuid4()}")

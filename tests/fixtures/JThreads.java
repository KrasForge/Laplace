// The JVM under recording (#282): the collector's and compiler's threads,
// a thread pool, SecureRandom, hash codes, and timers.
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;

public class JThreads {
    public static void main(String[] a) throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(3);
        AtomicLong sum = new AtomicLong();
        List<Future<Integer>> fs = new ArrayList<>();
        for (int i = 0; i < 200; i++) {
            final int k = i;
            fs.add(pool.submit(() -> { sum.addAndGet(k); return k; }));
        }
        int back = 0;
        for (Future<Integer> f : fs) back += f.get();
        pool.shutdown();
        byte[] r = new byte[8];
        new SecureRandom().nextBytes(r);
        List<byte[]> junk = new ArrayList<>();
        for (int i = 0; i < 300; i++) { junk.add(new byte[10000]); if (junk.size() > 20) junk.clear(); }
        Thread.sleep(3);
        System.out.println("java: sum " + sum.get() + " " + back + ", random " + HexFormat.of().formatHex(r)
                + ", identity " + (System.identityHashCode(junk) != 0));
    }
}

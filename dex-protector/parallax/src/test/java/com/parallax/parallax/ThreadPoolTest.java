package com.parallax.parallax;

import com.parallax.parallax.task.ThreadPool;
import org.junit.Test;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;

import static org.junit.Assert.*;

public class ThreadPoolTest {
    @Test public void multipleBatchesDrainAndRejectAfterClose() throws Exception {
        for (int batch = 0; batch < 2; batch++) {
            CountDownLatch completed = new CountDownLatch(100);
            ThreadPool workers = new ThreadPool();
            try (workers) {
                for (int i = 0; i < 100; i++) workers.execute(completed::countDown);
            }
            assertTrue(completed.await(10, TimeUnit.SECONDS));
            assertThrows(RejectedExecutionException.class, () -> workers.execute(completed::countDown));
        }
    }
}

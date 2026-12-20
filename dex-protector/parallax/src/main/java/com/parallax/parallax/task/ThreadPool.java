package com.parallax.parallax.task;

import com.parallax.parallax.config.Const;

import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

/**
 * @author parallax
 */
public final class ThreadPool implements AutoCloseable {
    private static final int CORE_POOL_SIZE = 2;
    private final ThreadPoolExecutor executor = new ThreadPoolExecutor(
            CORE_POOL_SIZE,
            CORE_POOL_SIZE,
            0L,
            TimeUnit.MILLISECONDS,
            new ArrayBlockingQueue<>(16),
            new CustomThreadFactory(), (task, pool) -> {
                if (pool.isShutdown()) throw new java.util.concurrent.RejectedExecutionException();
                task.run();
            });

    public static class CustomThreadFactory implements ThreadFactory {
        @Override
        public Thread newThread(Runnable r) {
            Thread t = new Thread(r);
            t.setName(Const.DEFAULT_THREAD_NAME + "-" + t.getId());
            return t;
        }
    }

    public void execute(Runnable task){
        executor.execute(task);
    }

    @Override public void close(){
        executor.shutdown();
    }
}

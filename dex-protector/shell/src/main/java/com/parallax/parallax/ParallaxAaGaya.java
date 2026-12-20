package com.parallax.parallax;

import android.app.Activity;
import android.os.Bundle;
import android.widget.EditText;
import android.widget.TextView;
import android.view.WindowManager;

import com.parallax.keystore.KeyPolicy;
import com.parallax.keystore.exceptions.HardwareUnavailableException;
import com.parallax.keystore.exceptions.KeyInvalidatedException;
import com.parallax.keystore.exceptions.KeyNotFoundException;
import com.parallax.keystore.exceptions.RecordException;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;

public class ParallaxAaGaya extends Activity {
    private AppData vault;
    private EditText note;
    private TextView status;
    private Future<byte[]> operation;
    private final Runnable completion = this::finishOperation;
    private boolean loading;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        setContentView(R.layout.activity_main);
        note = findViewById(R.id.note);
        status = findViewById(R.id.show_text);
        if (!AppData.supportedApi()) {
            status.setText(R.string.note_unavailable);
            enable(false);
            return;
        }
        vault = new AppData(this, KeyPolicy.STRONGBOX_PREFERRED_WITH_TEE_FALLBACK);
        findViewById(R.id.save).setOnClickListener(v -> start(R.id.save));
        findViewById(R.id.load).setOnClickListener(v -> start(R.id.load));
        findViewById(R.id.rotate).setOnClickListener(v -> start(R.id.rotate));
    }

    private void enable(boolean value) {
        note.setEnabled(value);
        for (int id : new int[]{R.id.save, R.id.load, R.id.rotate}) findViewById(id).setEnabled(value);
    }

    private void start(int id) {
        if (operation != null) return;
        loading = id == R.id.load;
        try {
            if (id == R.id.save) {
                byte[] bytes = note.getText().toString().getBytes(StandardCharsets.UTF_8);
                try { operation = vault.saveNote(bytes); }
                finally { Arrays.fill(bytes, (byte) 0); }
            } else {
                operation = loading ? vault.loadNote() : vault.rotateNote();
            }
            enable(false);
            status.setText(R.string.note_busy);
            status.post(completion);
        } catch (RejectedExecutionException busy) {
            status.setText(R.string.note_error);
        }
    }

    private void finishOperation() {
        if (!operation.isDone()) {
            status.postDelayed(completion, 75);
            return;
        }
        try {
            byte[] result = operation.get(); // completed Future only
            try {
                if (loading) note.setText(new String(result, StandardCharsets.UTF_8));
            } finally {
                Arrays.fill(result, (byte) 0);
            }
            status.setText(R.string.note_done);
        } catch (ExecutionException failure) {
            Throwable cause = failure.getCause();
            int message = R.string.note_error;
            if (cause instanceof HardwareUnavailableException) message = R.string.note_unavailable;
            if (cause instanceof KeyNotFoundException || cause instanceof KeyInvalidatedException)
                message = R.string.note_recover;
            if (cause instanceof RecordException) {
                switch (((RecordException) cause).reason) {
                    case MISSING: message = R.string.note_missing; break;
                    case CORRUPT: message = R.string.note_recover; break;
                    case UNLOCK_REQUIRED: message = R.string.note_locked; break;
                    default: break;
                }
            }
            status.setText(message);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            status.setText(R.string.note_error);
        } finally {
            operation = null;
            enable(true);
        }
    }

    @Override protected void onDestroy() {
        status.removeCallbacks(completion);
        if (operation != null) operation.cancel(false);
        super.onDestroy();
    }
}

package net.xsiar.pocket;

import java.io.*;
import java.util.Arrays;
import java.util.concurrent.*;

final class Worker {
    static final int FILE = 4 << 20, PACKET = 5 << 20, KIT = 433;
    private final String executable;

    Worker(String directory) {
        executable = directory + "/libpocket.so";
    }

    static byte[] bounded(InputStream stream, int max) throws IOException {
        if (stream == null) throw new IOException();
        byte[] buffer = new byte[max + 1];
        try (InputStream source = stream) {
            int n = 0;
            while (n <= max) {
                int count = source.read(buffer, n, buffer.length - n);
                if (count < 0) return Arrays.copyOf(buffer, n);
                if (count == 0) throw new IOException();
                n += count;
            }
            throw new IOException();
        } finally {
            Arrays.fill(buffer, (byte) 0);
        }
    }

    byte[] run(String mode, byte[] password, byte[] kit, byte[] file) throws Exception {
        if (password.length == 0 || password.length > 4096 ||
            (mode.equals("create") ? kit.length != 0 : kit.length != KIT)) throw new IOException();
        Process child = new ProcessBuilder(executable, mode).start();
        ScheduledExecutorService timer = Executors.newSingleThreadScheduledExecutor();
        timer.schedule(() -> { child.destroyForcibly(); }, 60, TimeUnit.SECONDS);
        byte[] result = null;
        try {
            try (DataOutputStream pipe = new DataOutputStream(child.getOutputStream())) {
                pipe.writeInt(password.length);
                pipe.write(password);
                pipe.write(kit);
                pipe.write(file);
            }
            int limit = mode.equals("create") ? KIT : (mode.equals("open") ? FILE : PACKET);
            result = bounded(child.getInputStream(), limit);
            if (child.waitFor() != 0 || (mode.equals("create") && result.length != KIT) ||
                (mode.equals("seal") && result.length == 0)) throw new IOException();
            byte[] ok = result;
            result = null;
            return ok;
        } finally {
            timer.shutdownNow();
            child.destroyForcibly();
            child.getErrorStream().close();
            wipe(result);
        }
    }

    static void wipe(byte[] data) {
        if (data != null) Arrays.fill(data, (byte) 0);
    }

    void check() throws Exception {
        byte[] marker = new byte[]{0, 83, 73, -1};
        byte[] pw = "only a disposable test".getBytes("UTF-8");
        byte[] keys = run("create", pw, new byte[0], new byte[0]);
        byte[] sealed = run("seal", pw, keys, marker);
        if (!Arrays.equals(marker, run("open", pw, keys, sealed))) throw new IOException();
        sealed[sealed.length - 1] ^= 1;
        try {
            run("open", pw, keys, sealed);
        } catch (IOException expected) {
            return;
        }
        throw new IOException();
    }
}

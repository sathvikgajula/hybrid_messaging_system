// Disposable Linux test. Never link this driver to a product or real token.
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import static java.nio.file.StandardOpenOption.*;

final class CustodyRestart {
    private static final String INDEX = "0x1500017";
    private static final Path TEMP = Path.of("staging");
    private static final int SIZE = 8 + 60 + 32;
    private static void require(boolean ok) {
        if (!ok) throw new IllegalStateException("custody transaction refused");
    }
    private static byte[] hash(byte[] bytes) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(bytes);
    }
    // The private test token starts empty. Distinct, deterministic object IDs let
    // recovery find a key even when its creating process left no file behind.
    private static byte[] binding(String purpose, long epoch) throws Exception {
        var h = MessageDigest.getInstance("SHA-256");
        h.update(("Sealed disposable NV trial v1/" + purpose + "/")
                 .getBytes(java.nio.charset.StandardCharsets.US_ASCII));
        return h.digest(ByteBuffer.allocate(8).putLong(epoch).array());
    }
    private static Path slot(long e) { return Path.of("slot" + (e & 1)); }
    private static void syncDirectory() throws Exception {
        try (var dir = FileChannel.open(Path.of("."), READ)) { dir.force(true); }
    }
    private static void cut(String fault, String here) {
        if (here.equals(fault)) Runtime.getRuntime().halt(86);
    }
    private static void publish(Path destination, byte[] record, String fault) throws Exception {
        try (var f = FileChannel.open(TEMP, CREATE_NEW, WRITE)) {
            var b = ByteBuffer.wrap(record);
            while (b.hasRemaining()) require(f.write(b) > 0);
            f.force(true);
        }
        cut(fault, "synced");
        Files.move(TEMP, destination, StandardCopyOption.ATOMIC_MOVE);
        syncDirectory();
    }

    interface Anchor {
        long read() throws Exception;
        void increment() throws Exception;
        void create(long e) throws Exception;
        byte[] mint(long e) throws Exception;
        byte[] fingerprint(long e, byte[] capsule) throws Exception;
        void retire(long e) throws Exception;
    }

    private static final class Token implements Anchor {
        final String helper;
        final boolean model;
        Token(String mode) {
            model = mode.equals("model");
            if (model) {
                helper = System.getenv("CUSTODY_FILE_MODEL");
                require(Path.of(helper).isAbsolute() && Files.isRegularFile(Path.of(helper)));
            } else {
                require(mode.equals("swtpm"));
                require("isolated".equals(System.getenv("SEALED_TEST_TOKEN")));
                require("swtpm:host=127.0.0.1,port=2321".equals(System.getenv("TPM2TOOLS_TCTI")));
                helper = System.getenv("SEALED_TRIAL_PROVIDER");
                require(Path.of(helper).isAbsolute() && Files.isExecutable(Path.of(helper)));
            }
        }
        private ProcessBuilder tool(String op) {
            if (model) return new ProcessBuilder("bash",helper,op);
            return switch (op) {
                case "read" -> new ProcessBuilder("tpm2_nvread","-C",INDEX,"-s","8",INDEX);
                case "increment" -> new ProcessBuilder("tpm2_nvincrement","-C",INDEX,INDEX);
                default -> new ProcessBuilder(helper,op);
            };
        }
        private byte[] invoke(int length, byte[] input, ProcessBuilder... stages) throws Exception {
            for (var stage : stages) stage.redirectError(ProcessBuilder.Redirect.INHERIT);
            var ps = ProcessBuilder.startPipeline(List.of(stages));
            try {
                try (var w = ps.get(0).getOutputStream()) { w.write(input); }
                byte[] out = ps.get(ps.size()-1).getInputStream().readNBytes(length+1);
                require(out.length == length);
                for (var p : ps) require(p.waitFor() == 0);
                return out;
            } finally {
                for (var p : ps) if (p.isAlive()) p.destroyForcibly();
            }
        }
        public long read() throws Exception {
            return ByteBuffer.wrap(invoke(8, new byte[0],tool("read"))).getLong();
        }
        public void increment() throws Exception {
            invoke(0, new byte[0], tool("increment"));
        }
        public void create(long e) throws Exception {
            invoke(0, binding("id",e), tool("create"));
        }
        public void retire(long e) throws Exception {
            invoke(0, binding("id",e), tool("retire-if-present"));
        }
        private byte[] request(long e, byte[] body) throws Exception {
            return ByteBuffer.allocate(64 + body.length)
                    .put(binding("id",e)).put(binding("aad",e)).put(body).array();
        }
        public byte[] mint(long e) throws Exception {
            return invoke(60, request(e,new byte[0]), tool("mint"));
        }
        public byte[] fingerprint(long e, byte[] capsule) throws Exception {
            // The pipe goes directly from Cryptoki to a fresh synthetic worker.
            return invoke(32, request(e,capsule), tool("open"),
                    new ProcessBuilder("java","-cp",System.getProperty("java.class.path"),
                            "CustodyRestart","worker"));
        }
    }

    private static long version(Anchor a) throws Exception {
        long e = a.read();
        require(e > 0 && e < Long.MAX_VALUE - 1);
        return e;
    }
    private static byte[] verify(Anchor a, long e) throws Exception {
        require(Files.isRegularFile(slot(e), LinkOption.NOFOLLOW_LINKS));
        try (var input = Files.newInputStream(slot(e), LinkOption.NOFOLLOW_LINKS)) {
            byte[] raw = input.readNBytes(SIZE+1);
            require(raw.length == SIZE);
            var data = ByteBuffer.wrap(raw);
            require(data.getLong() == e);
            byte[] capsule = new byte[60], digest = new byte[32];
            data.get(capsule).get(digest);
            require(MessageDigest.isEqual(digest,a.fingerprint(e,capsule)));
            return digest;
        }
    }
    private static void stage(Anchor a, long e, String fault) throws Exception {
        require(Files.notExists(slot(e), LinkOption.NOFOLLOW_LINKS));
        a.create(e);
        cut(fault,"created");
        byte[] capsule = a.mint(e);
        byte[] digest = a.fingerprint(e,capsule);
        require(capsule.length == 60 && digest.length == 32);
        publish(slot(e),ByteBuffer.allocate(SIZE).putLong(e).put(capsule).put(digest).array(),fault);
        require(MessageDigest.isEqual(verify(a,e),digest));
        cut(fault,"prepared");
    }
    private static byte[] recover(Anchor a, long e, String fault) throws Exception {
        // Never choose the highest file version. Only the NV-selected record is live.
        byte[] digest = verify(a,e);
        require(version(a) == e);
        if (e > 1) a.retire(e-1);
        a.retire(e+1);
        cut(fault,"retired");
        Files.deleteIfExists(slot(e+1));
        Files.deleteIfExists(TEMP);
        syncDirectory();
        require(version(a) == e);
        return digest;
    }

    static void transaction(Anchor a, String operation, String fault) throws Exception {
        try (var f=FileChannel.open(Path.of("transaction.lock"), CREATE, WRITE);
             var lock=f.tryLock()) {
            require(lock != null);
            long e=version(a);
            if ("init".equals(operation)) {
                // Provisioning is separate. Never bootstrap to repair missing state.
                Files.createFile(Path.of("initialized"));
                syncDirectory();
                stage(a,e,"");
            } else {
                require(Files.isRegularFile(Path.of("initialized"),LinkOption.NOFOLLOW_LINKS));
                require(List.of("read","advance","finish").contains(operation));
            }
            byte[] digest = recover(a,e,"");
            if ("advance".equals(operation)) {
                stage(a,e+1,fault);
                require(version(a) == e);
                a.increment();
                cut(fault,"advanced");
                require(version(a) == ++e);
                digest = recover(a,e,fault);
            } else if ("finish".equals(operation)) {
                a.retire(e);
                Files.delete(slot(e));
                syncDirectory();
                return;
            }
            System.out.println(e + " " + HexFormat.of().formatHex(digest));
        }
    }
    public static void main(String[] args) throws Exception {
        if (args.length == 1 && "worker".equals(args[0])) {
            byte[] key=System.in.readNBytes(33);
            try {
                require(key.length == 32);
                System.out.write(hash(key));
                System.out.flush();
                require(!System.out.checkError());
            } finally {
                Arrays.fill(key,(byte)0);
            }
            return;
        }
        require(args.length == 2 || args.length == 3);
        transaction(new Token(args[0]),args[1],args.length==3?args[2]:"");
    }
}

// Isolated SoftHSM / swtpm acceptance fixture. No product or account data.
// The process receives an opaque AES handle, not its encoded value.
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.channels.FileChannel;
import java.security.KeyStore;
import java.security.Provider;
import java.security.Security;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import static java.nio.file.StandardOpenOption.*;

final class TokenTrial {
    private static final Path RECORD = Path.of("trial.bin");
    private static void check(boolean ok) {
        if (!ok) throw new IllegalStateException("custody trial");
    }
    private static long counter() throws Exception {
        var p = new ProcessBuilder("tpm2_nvread", "-C", "0x1500016", "-s", "8", "0x1500016")
                .redirectError(ProcessBuilder.Redirect.INHERIT).start();
        byte[] bytes = p.getInputStream().readNBytes(9);
        check(p.waitFor() == 0 && bytes.length == 8);
        return ByteBuffer.wrap(bytes).getLong();
    }
    public static void main(String[] args) throws Exception {
        check(args.length == 1 && "isolated".equals(System.getenv("SEALED_TEST_TOKEN")));
        Provider provider = Security.getProvider("SunPKCS11").configure("softhsm.cfg");
        KeyStore store = KeyStore.getInstance("PKCS11", provider);
        store.load(null, System.getenv("FIXTURE_PIN").toCharArray());
        long epoch = counter();
        check(epoch > 0);
        String name = "trial-" + Long.toUnsignedString(epoch);
        byte[] message = new byte[96];
        Arrays.fill(message, (byte)42);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding", provider);
        if (args[0].equals("create")) {
            check(!store.containsAlias(name) && !Files.exists(RECORD));
            var generator = KeyGenerator.getInstance("AES",provider);
            generator.init(256);
            var key = generator.generateKey();
            check(key.getEncoded() == null);
            store.setEntry(name,new KeyStore.SecretKeyEntry(key),null);
            byte[] nonce = new byte[12];
            new java.security.SecureRandom().nextBytes(nonce);
            cipher.init(Cipher.ENCRYPT_MODE,key,new GCMParameterSpec(128,nonce));
            cipher.updateAAD(ByteBuffer.allocate(8).putLong(epoch).array());
            byte[] body = cipher.doFinal(message);
            byte[] iv = cipher.getIV();
            check(iv.length == 12 && body.length == message.length + 16);
            var data = ByteBuffer.allocate(8+iv.length+body.length).putLong(epoch).put(iv).put(body);
            data.flip();
            try (var file = FileChannel.open(RECORD,WRITE,CREATE_NEW)) {
                while (data.hasRemaining()) file.write(data);
                file.force(true);
            }
            try (var directory = FileChannel.open(Path.of("."),READ)) { directory.force(true); }
            System.out.println("token-encrypt-ok");
            return;
        }
        check(Files.size(RECORD) == 132);
        var data = ByteBuffer.wrap(Files.readAllBytes(RECORD));
        long recorded = data.getLong();
        if (recorded != epoch) {
            check(recorded < epoch && args[0].equals("stale"));
            System.out.println("token-stale-refused");
            return;
        }
        check(args[0].equals("open"));
        var key = (SecretKey)store.getKey(name,null);
        check(key != null && key.getEncoded() == null);
        byte[] iv = new byte[12], body = new byte[data.remaining()-12];
        data.get(iv).get(body);
        cipher.init(Cipher.DECRYPT_MODE,key,new GCMParameterSpec(128,iv));
        cipher.updateAAD(ByteBuffer.allocate(8).putLong(epoch).array());
        check(Arrays.equals(message,cipher.doFinal(body)));
        check(counter() == epoch);
        System.out.println("token-reopen-ok");
    }
}

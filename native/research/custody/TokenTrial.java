// Test-only state driver. The native helper performs AES-GCM in the token.
// Only the synthetic test plaintext, authenticated public version and opaque
// object ID are passed to the helper. The version source must be explicit.
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.security.MessageDigest;
import java.security.SecureRandom;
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
    private static byte[] invoke(String operation, byte[] id, int expected, byte[]... payload) throws Exception {
        var proc = new ProcessBuilder(System.getenv("SEALED_TRIAL_PROVIDER"), operation)
                .redirectError(ProcessBuilder.Redirect.INHERIT).start();
        try(var pipe=proc.getOutputStream()) {
            pipe.write(id);
            for (byte[] part:payload) pipe.write(part);
        } catch (IOException e) {
            proc.destroyForcibly();
            throw e;
        }
        byte[] bytes=proc.getInputStream().readNBytes(1025);
        check(bytes.length<=1024 && proc.waitFor()==expected && (expected==0 || bytes.length==0));
        return bytes;
    }
    private static byte[] aad(long epoch, byte[] id) throws Exception {
        var hash=MessageDigest.getInstance("SHA-256");
        hash.update(ByteBuffer.allocate(8).putLong(epoch).array());
        return hash.digest(id);
    }
    public static void main(String[] args) throws Exception {
        check(args.length==1 && "isolated".equals(System.getenv("SEALED_TEST_TOKEN")));
        long epoch=counter();
        check(epoch>0);
        byte[] message=new byte[96], id=new byte[32];
        Arrays.fill(message,(byte)42);
        if (args[0].equals("create")) {
            check(!Files.exists(RECORD));
            new SecureRandom().nextBytes(id);
            invoke("create",id,0);
            byte[] body=invoke("seal",id,0,aad(epoch,id),message);
            check(body.length==124 && counter()==epoch);
            var data=ByteBuffer.allocate(164).putLong(epoch).put(id).put(body).flip();
            try (var file=FileChannel.open(RECORD,WRITE,CREATE_NEW)) {
                while(data.hasRemaining()) file.write(data);
                file.force(true);
            }
            try (var directory=FileChannel.open(Path.of("."),READ)) {directory.force(true);}
            System.out.println("token-encrypt-ok");
            return;
        }
        check(Files.size(RECORD)==164);
        var data=ByteBuffer.wrap(Files.readAllBytes(RECORD));
        long recorded=data.getLong();
        data.get(id);
        if(recorded!=epoch) {
            check(recorded<epoch && args[0].equals("stale"));
            System.out.println("token-stale-refused");
            // Final teardown in this disposable fixture only.
            invoke("retire",id,0);
            return;
        }
        check(args[0].equals("open"));
        byte[] body=new byte[124];
        data.get(body);
        invoke("open",id,4,aad(epoch+1,id),body);
        check(Arrays.equals(message,invoke("open",id,0,aad(epoch,id),body)));
        check(counter()==epoch);
        System.out.println("token-reopen-ok");
    }
}

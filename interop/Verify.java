import java.nio.file.*;
import java.security.*;
import java.security.spec.X509EncodedKeySpec;
import java.util.*;
import static java.nio.charset.StandardCharsets.US_ASCII;

// Independent JDK 25 example. Deliberately accepts only the dual policy.
public class Verify {
    static void require(boolean ok) throws SignatureException {
        if (!ok) throw new SignatureException("Manifest, key or signature mismatch");
    }

    static String[] lines(String path, int count) throws Exception {
        try (var in = Files.newInputStream(Path.of(path))) {
            byte[] bytes = in.readNBytes(16385);
            require(bytes.length <= 16384);
            for (byte b : bytes) require(b == 10 || (b >= 32 && b < 127));
            String[] fields = new String(bytes, US_ASCII).split("\n", -1);
            require(fields.length == count + 1 && fields[count].isEmpty());
            return fields;
        }
    }

    static byte[] decode(String text) throws Exception {
        byte[] data = Base64.getDecoder().decode(text);
        require(Base64.getEncoder().encodeToString(data).equals(text));
        return data;
    }

    static void verify(String alg, String key, byte[] message, String signature) throws Exception {
        var pub = KeyFactory.getInstance(alg).generatePublic(new X509EncodedKeySpec(decode(key)));
        var verifier = Signature.getInstance(alg);
        verifier.initVerify(pub);
        verifier.update(message);
        require(verifier.verify(decode(signature)));
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 6) throw new IllegalArgumentException("Verify ARTIFACT BUNDLE TRUST ORG PROJECT VERSION");
        Path file = Path.of(args[0]);
        var b = lines(args[1], 11);
        var t = lines(args[2], 6);
        require(t[0].equals("QFORGE-TRUST-V1") && t[1].equals(args[3]) && t[2].equals(args[4]));
        require(t[3].matches("[1-9][0-9]{0,5}") && args[3].matches("[a-z][a-z0-9-]{0,39}"));
        require(args[4].matches("[a-z][a-z0-9-]{0,39}") && args[5].matches("[A-Za-z0-9][A-Za-z0-9._+-]{0,63}"));
        String name = file.getFileName().toString();
        require(name.matches("[A-Za-z0-9][A-Za-z0-9._+-]{0,127}") && !name.endsWith("."));
        var hash = MessageDigest.getInstance("SHA-512");
        long length;
        try (var in = new DigestInputStream(Files.newInputStream(file), hash)) {
            length = in.transferTo(java.io.OutputStream.nullOutputStream());
        }
        String[] expected = {"QFORGE-SIGN-V1", args[3], args[4], args[5], t[3], "dual", name,
                             Long.toString(length), HexFormat.of().formatHex(hash.digest())};
        require(Arrays.equals(expected, Arrays.copyOf(b, 9)));
        byte[] message = (String.join("\n", expected) + "\n").getBytes(US_ASCII);
        verify("Ed25519", t[4], message, b[9]);
        verify("ML-DSA-65", t[5], message, b[10]);
        System.out.println("VERIFIED offline by Java (Ed25519 + ML-DSA-65)");
    }
}

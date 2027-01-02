import app.vigil.security.ml.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

// Test classpath only. No Android context, provider, mailbox, link fetch or remote AI.
public class OfflineScore {
    public static void main(String[] args) throws Exception {
        FreshMessagesTest.load();
        // Optional local candidate, for comparison before replacing the bundled asset.
        String candidate = System.getenv("VIGIL_EVAL_ONNX");
        if (candidate != null) {
            MessageModel.INSTANCE.load$app_debug(Files.readAllBytes(Path.of(candidate)),
                    Files.readAllLines(Path.of("src/main/assets/models/message_words.txt")));
            if (!Boolean.TRUE.equals(MessageModel.INSTANCE.healthy$app_debug()))
                throw new IllegalStateException("Candidate failed Android reader checks");
        }
        var input = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        String line;
        while ((line = input.readLine()) != null) {
            var row = line.split("\t", 3);
            if (row.length != 3 || !row[0].matches("[0-9]+")) throw new IllegalArgumentException();
            boolean email = row[1].equals("email");
            TextVerdict result = ScamAnalyzer.INSTANCE.analyze(null, row[2], null, List.of(),
                    false, null, email ? row[2] : null, MessageModel.SCAM, !email, false, "", false, null, false);
            System.out.println(row[0] + "\t" + (result.isScam() ? 1 : 0) + "\t" + result.getSeverity().name());
        }
    }
}

package org.jahia.community.bruteforceloginprotection;

import org.json.JSONObject;
import org.junit.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;

/**
 * i18next displays the key itself when a text is missing, so a forgotten entry shows up as "jails.maxRetryHint" on the
 * page and raises no error.
 */
public class InterfaceTextsTest {

    private static final Path SOURCES = Paths.get("src/javascript");
    private static final Path ENGLISH = Paths.get("src/main/resources/javascript/locales/en.json");
    private static final Pattern LITERAL_KEY = Pattern.compile("\\bt\\(\\s*'([\\w.-]+)'");

    @Test
    public void everyTextUsedByTheInterfaceExistsInEnglish() throws IOException {
        // Arrange
        final JSONObject texts = new JSONObject(read(ENGLISH));
        final Set<String> usedKeys = usedKeys();

        // Act
        final Set<String> missing = usedKeys.stream()
                .filter(key -> !isText(texts, key))
                .collect(Collectors.toCollection(TreeSet::new));

        // Assert
        assertFalse("no key found in " + SOURCES, usedKeys.isEmpty());
        assertEquals("keys without a text in " + ENGLISH, new TreeSet<String>(), missing);
    }

    private static Set<String> usedKeys() throws IOException {
        final List<Path> files;
        try (Stream<Path> paths = Files.walk(SOURCES)) {
            files = paths.filter(path -> path.toString().endsWith(".jsx")).collect(Collectors.toList());
        }

        final Set<String> keys = new TreeSet<>();
        for (Path file : files) {
            final Matcher matcher = LITERAL_KEY.matcher(read(file));
            while (matcher.find()) {
                keys.add(matcher.group(1));
            }
        }
        return keys;
    }

    private static boolean isText(JSONObject texts, String key) {
        final Object value = texts.optQuery("/" + key.replace('.', '/'));
        return value instanceof String && !((String) value).trim().isEmpty();
    }

    private static String read(Path file) throws IOException {
        return new String(Files.readAllBytes(file), StandardCharsets.UTF_8);
    }
}

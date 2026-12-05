package org.jahia.community.bruteforceloginprotection.graphql;

import graphql.annotations.annotationTypes.GraphQLName;
import org.junit.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The module ships an API scope that opens its GraphQL namespace to holders of
 * bruteForceLoginProtectionAdmin. Jahia checks every field against "graphql.&lt;Type&gt;.&lt;field&gt;",
 * so every type the namespace returns must be granted, or its fields answer "Permission denied".
 */
public class ApiScopeConfigurationTest {

    private static final String SCOPE_FILE =
            "src/main/resources/META-INF/configurations/org.jahia.bundles.api.authorization-brute-force-login-protection.yml";

    private static final String TYPES_PACKAGE = "org.jahia.community.bruteforceloginprotection.graphql.types";
    private static final String TYPES_DIR =
            "src/main/java/org/jahia/community/bruteforceloginprotection/graphql/types";

    private static List<String> lines() throws IOException {
        return Files.readAllLines(Paths.get(SCOPE_FILE), StandardCharsets.UTF_8);
    }

    private static List<String> grants() throws IOException {
        return lines().stream()
                .map(String::trim)
                .filter(l -> l.startsWith("- api:"))
                .map(l -> l.substring("- api:".length()).trim())
                .collect(Collectors.toList());
    }

    @Test
    public void startsWithTheDefaultConfigurationHeader() throws IOException {
        assertThat(lines().get(0)).isEqualTo("# default configuration - won't be overridden");
    }

    @Test
    public void appliesOnlyToHoldersOfTheModulePermissionOnTheRoot() throws IOException {
        List<String> trimmed = lines().stream().map(String::trim).collect(Collectors.toList());
        assertThat(trimmed).contains("- user_permission: bruteForceLoginProtectionAdmin", "path: /");
    }

    @Test
    public void grantsTheNamespaceAndEveryTypeItReturns() throws Exception {
        List<Class<?>> types = new ArrayList<>(Arrays.asList(
                BruteForceLoginProtectionQuery.class, BruteForceLoginProtectionMutation.class));
        try (Stream<Path> files = Files.list(Paths.get(TYPES_DIR))) {
            for (Path file : files.filter(f -> f.toString().endsWith(".java")).collect(Collectors.toList())) {
                String simpleName = file.getFileName().toString().replace(".java", "");
                types.add(Class.forName(TYPES_PACKAGE + "." + simpleName));
            }
        }

        List<String> expected = types.stream()
                .filter(t -> t.isAnnotationPresent(GraphQLName.class))
                .map(t -> "graphql." + t.getAnnotation(GraphQLName.class).value())
                .collect(Collectors.toList());
        expected.add("graphql.Query.bruteForceLoginProtection");
        expected.add("graphql.Mutation.bruteForceLoginProtection");

        assertThat(types).hasSizeGreaterThan(2);
        assertThat(grants()).containsExactlyInAnyOrderElementsOf(expected);
    }

    @Test
    public void grantsNothingOutsideTheModuleNamespace() throws IOException {
        assertThat(grants()).allMatch(g -> g.startsWith("graphql.BruteForceLoginProtection")
                || g.endsWith(".bruteForceLoginProtection"));
    }
}

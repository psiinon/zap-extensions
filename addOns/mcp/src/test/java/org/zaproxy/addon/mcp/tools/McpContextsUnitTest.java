/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2026 The ZAP Development Team
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.zaproxy.addon.mcp.tools;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.sameInstance;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.Arrays;
import java.util.List;
import java.util.regex.Pattern;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.zaproxy.addon.mcp.ExtensionMcp;
import org.zaproxy.addon.mcp.McpToolException;
import org.zaproxy.zap.model.Context;
import org.zaproxy.zap.testutils.TestUtils;

/** Unit tests for {@link McpContexts}. */
class McpContextsUnitTest extends TestUtils {

    private FakeSession fakeSession;

    @BeforeEach
    void setUp() {
        mockMessages(new ExtensionMcp());
        fakeSession = new FakeSession();
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "https://example.com",
                "https://example.com/app?x=1&y=(2)",
                "https://example.com/a+b/[c]/{d}/*/$/^/|",
                "http://example.com:8080/path\\with\\backslashes"
            })
    void shouldEscapeUrlSoRegexMatchesOnlyUrlPrefix(String url) {
        // Given / When
        String regex = McpContexts.urlPrefixRegex(url);

        // Then
        Pattern pattern = assertDoesNotThrow(() -> Pattern.compile(regex));
        assertThat(pattern.matcher(url).matches(), is(true));
        assertThat(pattern.matcher(url + "/more").matches(), is(true));
        assertThat(pattern.matcher("https://other.example.org/").matches(), is(false));
    }

    @Test
    void shouldNotTreatDotAsWildcard() {
        // Given
        Pattern pattern = Pattern.compile(McpContexts.urlPrefixRegex("https://example.com"));

        // When / Then
        assertThat(pattern.matcher("https://exampleXcom").matches(), is(false));
    }

    @Test
    void shouldCreateContextNamedAfterUrl() {
        // Given / When
        Context context =
                McpContexts.getOrCreateUrlContext(fakeSession.session(), "https://example.com");

        // Then
        assertThat(context.getName(), is(equalTo("example.com")));
        assertThat(
                context.getIncludeInContextRegexs(),
                contains(McpContexts.urlPrefixRegex("https://example.com")));
        assertThat(fakeSession.saved(), contains(context));
    }

    @Test
    void shouldNotChangeOrDeleteExistingContextWithSameName() {
        // Given
        Context userContext = fakeSession.addContext("example.com", "https://example.com/app.*");

        // When
        Context context =
                McpContexts.getOrCreateUrlContext(fakeSession.session(), "https://example.com");

        // Then
        assertThat(context, is(not(sameInstance(userContext))));
        assertThat(context.getName(), is(equalTo("example.com-2")));
        assertThat(fakeSession.contexts(), hasSize(2));
        assertThat(userContext.getIncludeInContextRegexs(), contains("https://example.com/app.*"));
        assertThat(fakeSession.deleted(), is(equalTo(List.of())));
    }

    @Test
    void shouldReuseContextCreatedForSameUrl() {
        // Given
        Context first =
                McpContexts.getOrCreateUrlContext(fakeSession.session(), "https://example.com");

        // When
        Context second =
                McpContexts.getOrCreateUrlContext(fakeSession.session(), "https://example.com");

        // Then
        assertThat(second, is(sameInstance(first)));
        assertThat(fakeSession.contexts(), hasSize(1));
    }

    @Test
    void shouldNotReuseContextWithExclusions() {
        // Given
        Context first =
                McpContexts.getOrCreateUrlContext(fakeSession.session(), "https://example.com");
        first.addExcludeFromContextRegex(".*logout.*");

        // When
        Context second =
                McpContexts.getOrCreateUrlContext(fakeSession.session(), "https://example.com");

        // Then
        assertThat(second, is(not(sameInstance(first))));
        assertThat(second.getName(), is(equalTo("example.com-2")));
    }

    @Test
    void shouldNotReuseBroaderUserContext() {
        // Given
        fakeSession.addContext("Everything", "https://example.com.*");

        // When
        Context context =
                McpContexts.getOrCreateUrlContext(fakeSession.session(), "https://example.com/app");

        // Then
        assertThat(context.getName(), is(equalTo("example.com/app")));
    }

    @Test
    void shouldReturnUniqueName() {
        // Given
        fakeSession.addContext("a", "x");
        fakeSession.addContext("a-2", "y");

        // When / Then
        assertThat(McpContexts.uniqueName(fakeSession.session(), "a"), is(equalTo("a-3")));
        assertThat(McpContexts.uniqueName(fakeSession.session(), "b"), is(equalTo("b")));
    }

    @Test
    void shouldAcceptValidAndBlankRegexes() {
        assertDoesNotThrow(
                () -> McpContexts.validateRegexes(Arrays.asList("a.*", "", null), "include"));
    }

    @Test
    void shouldNameInvalidRegexAndParameter() {
        // Given / When
        McpToolException e =
                assertThrows(
                        McpToolException.class,
                        () ->
                                McpContexts.validateRegexes(
                                        List.of("ok.*", "bad[", "x"), "exclude_regexes"));

        // Then
        assertThat(e.getMessage(), containsString("exclude_regexes"));
        assertThat(e.getMessage(), containsString("bad["));
    }
}

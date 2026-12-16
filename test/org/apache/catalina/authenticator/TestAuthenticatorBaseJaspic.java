/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.catalina.authenticator;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;

import javax.security.auth.Subject;
import javax.security.auth.callback.Callback;
import javax.security.auth.callback.CallbackHandler;
import javax.security.auth.callback.UnsupportedCallbackException;
import javax.security.auth.message.AuthException;
import javax.security.auth.message.AuthStatus;
import javax.security.auth.message.MessageInfo;
import javax.security.auth.message.MessagePolicy;
import javax.security.auth.message.callback.CallerPrincipalCallback;
import javax.security.auth.message.config.AuthConfigFactory;
import javax.security.auth.message.config.AuthConfigProvider;
import javax.security.auth.message.config.ServerAuthConfig;
import javax.security.auth.message.module.ServerAuthModule;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import org.junit.After;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.authenticator.jaspic.SimpleAuthConfigProvider;
import org.apache.catalina.startup.TesterServlet;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.buf.ByteChunk;
import org.apache.tomcat.util.descriptor.web.LoginConfig;

/**
 * Tests for the Jakarta Authentication (JASPIC) handling in
 * {@link AuthenticatorBase}.
 */
public class TestAuthenticatorBaseJaspic extends TomcatBaseTest {

    private static final String MODULE_KEY = "org.apache.catalina.authenticator.jaspic.ServerAuthModule.1";

    private static final String USER_HEADER = "X-Test-User";
    private static final String PASSWORD_HEADER = "X-Test-Password";

    // The CallbackHandler class each ServerAuthModule was initialised with
    private static final List<String> INITIALISED_HANDLERS = new CopyOnWriteArrayList<>();
    // The CallbackHandler class of each ServerAuthModule that cleaned a Subject
    private static final List<String> CLEANED_SUBJECT_HANDLERS = new CopyOnWriteArrayList<>();
    private static final List<String> SHARED_MODULES = new CopyOnWriteArrayList<>();

    private final List<String> registrationIDs = new ArrayList<>();


    @Before
    public void clearRecords() {
        INITIALISED_HANDLERS.clear();
        CLEANED_SUBJECT_HANDLERS.clear();
        SHARED_MODULES.clear();
    }


    @After
    public void removeRegistrations() {
        for (String registrationID : registrationIDs) {
            AuthConfigFactory.getFactory().removeRegistration(registrationID);
        }
        registrationIDs.clear();
    }


    /*
     * CVE-2024-52316. A ServerAuthContext that fails with an exception
     * without setting an HTTP status code must not result in a successful
     * (200) response.
     */
    @Test
    public void testValidateRequestAuthException() throws Exception {
        registerDefaultProvider(TesterServerAuthModuleException.class);

        Tomcat tomcat = getTomcatInstance();
        Context ctx = tomcat.addContext("", null);
        Tomcat.addServlet(ctx, "servlet", new TesterServlet());
        ctx.addServletMappingDecoded("/", "servlet");

        tomcat.start();

        ByteChunk bc = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/", bc, null);

        Assert.assertEquals(HttpServletResponse.SC_INTERNAL_SERVER_ERROR, rc);
        Assert.assertNotEquals("OK", bc.toString());
    }


    @Test
    public void testServerAuthConfigCreatedOncePerContext() throws Exception {
        registerDefaultProvider(TesterServerAuthModulePassword.class);

        Tomcat tomcat = getTomcatInstance();
        addContext(tomcat, "/a", new TesterAuthenticateServlet());
        addContext(tomcat, "/b", new TesterAuthenticateServlet());

        tomcat.start();

        for (int i = 0; i < 3; i++) {
            Assert.assertEquals(HttpServletResponse.SC_OK, doRequest("/a", "user", "password"));
            Assert.assertEquals(HttpServletResponse.SC_OK, doRequest("/b", "user", "password"));
        }

        // One ServerAuthConfig (and hence one module) per web application
        Assert.assertEquals(2, INITIALISED_HANDLERS.size());
        // A module must never be used for more than one web application
        Assert.assertTrue(SHARED_MODULES.toString(), SHARED_MODULES.isEmpty());
    }


    @Test
    public void testLogoutUsesServerAuthConfigOfContext() throws Exception {
        registerDefaultProvider(TesterServerAuthModulePassword.class);

        Tomcat tomcat = getTomcatInstance();
        addContext(tomcat, "/a", new TesterServlet());
        addContext(tomcat, "/b", new TesterLogoutServlet());

        tomcat.start();

        Assert.assertEquals(HttpServletResponse.SC_OK, doRequest("/a", "user", "password"));
        Assert.assertEquals(HttpServletResponse.SC_OK, doRequest("/b", "user", "password"));

        Assert.assertEquals(Collections.singletonList("/b"), CLEANED_SUBJECT_HANDLERS);
        Assert.assertTrue(SHARED_MODULES.toString(), SHARED_MODULES.isEmpty());
    }


    @Test
    public void testProviderRegistrationChange() throws Exception {
        registerDefaultProvider(TesterServerAuthModulePassword.class);

        Tomcat tomcat = getTomcatInstance();
        addContext(tomcat, "/a", new TesterServlet());

        tomcat.start();

        Assert.assertEquals(HttpServletResponse.SC_OK, doRequest("/a", "user", "password"));

        // Replace the default registration
        registerDefaultProvider(TesterServerAuthModuleDeny.class);

        Assert.assertEquals(HttpServletResponse.SC_FORBIDDEN, doRequest("/a", "user", "password"));
    }


    /*
     * If the provider cannot create a ServerAuthConfig the request fails with
     * a 500 response and the ServerAuthConfig is created again for the next
     * request.
     */
    @Test
    public void testServerAuthConfigFailureIsRetried() throws Exception {
        Map<String,String> properties = new HashMap<>();
        properties.put(MODULE_KEY, TesterServerAuthModulePassword.class.getName());
        registerDefaultProvider(new TesterFailOnceAuthConfigProvider(properties));

        Tomcat tomcat = getTomcatInstance();
        addContext(tomcat, "/a", new TesterServlet());

        tomcat.start();

        ByteChunk bc = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/a/", bc, createHeaders("user", "password"), null);
        Assert.assertEquals(HttpServletResponse.SC_INTERNAL_SERVER_ERROR, rc);
        Assert.assertFalse(bc.toString(), bc.toString().contains("Exception"));

        Assert.assertEquals(HttpServletResponse.SC_OK, doRequest("/a", "user", "password"));
    }


    private void addContext(Tomcat tomcat, String contextPath, HttpServlet servlet) {
        Context ctx = tomcat.addContext(contextPath, null);
        Tomcat.addServlet(ctx, "servlet", servlet);
        ctx.addServletMappingDecoded("/", "servlet");
        ctx.setLoginConfig(new LoginConfig("NONE", null, null, null));
        ctx.getPipeline().addValve(new NonLoginAuthenticator());
    }


    private int doRequest(String contextPath, String user, String password) throws IOException {
        ByteChunk bc = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + contextPath + "/", bc, createHeaders(user, password), null);
        if (rc == HttpServletResponse.SC_OK) {
            Assert.assertEquals("OK", bc.toString());
        }
        return rc;
    }


    private static Map<String,List<String>> createHeaders(String user, String password) {
        Map<String,List<String>> reqHeaders = new HashMap<>();
        reqHeaders.put(USER_HEADER, Collections.singletonList(user));
        reqHeaders.put(PASSWORD_HEADER, Collections.singletonList(password));
        return reqHeaders;
    }


    private void registerDefaultProvider(Class<? extends ServerAuthModule> moduleClass) {
        Map<String,String> properties = new HashMap<>();
        properties.put(MODULE_KEY, moduleClass.getName());
        registerDefaultProvider(new SimpleAuthConfigProvider(properties, null));
    }


    private void registerDefaultProvider(AuthConfigProvider provider) {
        String registrationID = AuthConfigFactory.getFactory().registerConfigProvider(provider, null, null, "Test");
        if (!registrationIDs.contains(registrationID)) {
            registrationIDs.add(registrationID);
        }
    }


    /*
     * Validates the user name and password from the request headers and
     * passes the authenticated user to the CallbackHandler the module was
     * initialised with. Each module instance is created for one ServerAuthConfig
     * and records if it is used for more than one web application.
     */
    public static class TesterServerAuthModulePassword implements ServerAuthModule {

        private CallbackHandler handler;
        private volatile String contextPath;

        @Override
        public void initialize(MessagePolicy requestPolicy, MessagePolicy responsePolicy,
                CallbackHandler handler, @SuppressWarnings("rawtypes") Map options) throws AuthException {
            this.handler = handler;
            INITIALISED_HANDLERS.add(handler.getClass().getName());
        }

        @SuppressWarnings("rawtypes")
        @Override
        public Class[] getSupportedMessageTypes() {
            return new Class[] { HttpServletRequest.class, HttpServletResponse.class };
        }

        @Override
        public AuthStatus validateRequest(MessageInfo messageInfo, Subject clientSubject, Subject serviceSubject)
                throws AuthException {
            HttpServletRequest request = (HttpServletRequest) messageInfo.getRequestMessage();
            HttpServletResponse response = (HttpServletResponse) messageInfo.getResponseMessage();

            recordContext(request);

            String user = request.getHeader(USER_HEADER);
            String password = request.getHeader(PASSWORD_HEADER);
            if ("user".equals(user) && "password".equals(password)) {
                CallerPrincipalCallback cpc = new CallerPrincipalCallback(clientSubject, user);
                try {
                    handler.handle(new Callback[] { cpc });
                } catch (IOException | UnsupportedCallbackException e) {
                    AuthException ae = new AuthException();
                    ae.initCause(e);
                    throw ae;
                }
                return AuthStatus.SUCCESS;
            }

            response.setStatus(HttpServletResponse.SC_FORBIDDEN);
            return AuthStatus.SEND_FAILURE;
        }

        @Override
        public AuthStatus secureResponse(MessageInfo messageInfo, Subject serviceSubject) throws AuthException {
            return AuthStatus.SEND_SUCCESS;
        }

        @Override
        public void cleanSubject(MessageInfo messageInfo, Subject subject) throws AuthException {
            HttpServletRequest request = (HttpServletRequest) messageInfo.getRequestMessage();
            recordContext(request);
            CLEANED_SUBJECT_HANDLERS.add(request.getContextPath());
        }

        private void recordContext(HttpServletRequest request) {
            String requestContextPath = request.getContextPath();
            if (contextPath == null) {
                contextPath = requestContextPath;
            } else if (!contextPath.equals(requestContextPath)) {
                SHARED_MODULES.add(contextPath + " used for " + requestContextPath);
            }
        }
    }


    /*
     * Rejects every request.
     */
    public static class TesterServerAuthModuleDeny extends TesterServerAuthModulePassword {

        @Override
        public AuthStatus validateRequest(MessageInfo messageInfo, Subject clientSubject, Subject serviceSubject)
                throws AuthException {
            ((HttpServletResponse) messageInfo.getResponseMessage()).setStatus(HttpServletResponse.SC_FORBIDDEN);
            return AuthStatus.SEND_FAILURE;
        }
    }


    /*
     * Fails to create a ServerAuthConfig on the first call.
     */
    public static class TesterFailOnceAuthConfigProvider extends SimpleAuthConfigProvider {

        private final AtomicBoolean failed = new AtomicBoolean(false);

        public TesterFailOnceAuthConfigProvider(Map<String,String> properties) {
            super(properties, null);
        }

        @Override
        public ServerAuthConfig getServerAuthConfig(String layer, String appContext, CallbackHandler handler)
                throws AuthException {
            if (failed.compareAndSet(false, true)) {
                throw new AuthException();
            }
            return super.getServerAuthConfig(layer, appContext, handler);
        }
    }


    /*
     * Authenticates the request (again) with HttpServletRequest.authenticate().
     */
    public static class TesterAuthenticateServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
            if (req.authenticate(resp)) {
                resp.setContentType("text/plain");
                resp.getWriter().print("OK");
            }
        }
    }


    /*
     * Logs the authenticated user out with HttpServletRequest.logout().
     */
    public static class TesterLogoutServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
            req.logout();
            resp.setContentType("text/plain");
            resp.getWriter().print("OK");
        }
    }


    public abstract static class TesterServerAuthModuleBase implements ServerAuthModule {

        protected CallbackHandler handler;

        @Override
        public void initialize(MessagePolicy requestPolicy, MessagePolicy responsePolicy,
                CallbackHandler handler, @SuppressWarnings("rawtypes") Map options) throws AuthException {
            this.handler = handler;
        }

        @SuppressWarnings("rawtypes")
        @Override
        public Class[] getSupportedMessageTypes() {
            return new Class[] { HttpServletRequest.class, HttpServletResponse.class };
        }

        @Override
        public AuthStatus secureResponse(MessageInfo messageInfo, Subject serviceSubject) throws AuthException {
            return AuthStatus.SEND_SUCCESS;
        }

        @Override
        public void cleanSubject(MessageInfo messageInfo, Subject subject) throws AuthException {
            // NO-OP
        }
    }


    public static class TesterServerAuthModuleException extends TesterServerAuthModuleBase {

        @Override
        public AuthStatus validateRequest(MessageInfo messageInfo, Subject clientSubject, Subject serviceSubject)
                throws AuthException {
            // Fail without setting an HTTP status code
            throw new AuthException();
        }
    }
}

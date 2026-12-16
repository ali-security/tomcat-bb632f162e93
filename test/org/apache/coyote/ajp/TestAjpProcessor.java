/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.coyote.ajp;

import java.io.IOException;
import java.io.InputStream;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import javax.servlet.AsyncContext;
import javax.servlet.ServletOutputStream;
import javax.servlet.WriteListener;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.Wrapper;
import org.apache.catalina.startup.Tomcat;

public class TestAjpProcessor extends AjpBaseTest {

    /*
     * Large enough that, while the proxy is not reading the response, most of it can not be written to the network
     * and has to be buffered by the non-blocking write.
     */
    private static final int NON_BLOCKING_RESPONSE_BODY_LENGTH = 16 * 1024 * 1024;

    private static final int NON_BLOCKING_REQUEST_BODY_PACKET_LENGTH = 1000;

    /*
     * A large non-blocking write followed by the end of the response. The end response message must not be written
     * until the data buffered by the non-blocking write has been written else the end response message will be
     * written part way through the response body and the rest of the response body will be read by the proxy as the
     * start of the next response.
     */
    @Test(timeout = 120000)
    public void testLargeNonBlockingWriteThenEndResponse() throws Exception {
        doTestLargeNonBlockingWrite(NonBlockingWriteServlet.ACTION_COMPLETE);
    }


    /*
     * A large non-blocking write followed by a flush. The flush message must not be written part way through the
     * response body.
     */
    @Test(timeout = 120000)
    public void testLargeNonBlockingWriteThenFlush() throws Exception {
        doTestLargeNonBlockingWrite(NonBlockingWriteServlet.ACTION_FLUSH);
    }


    /*
     * A large non-blocking write followed by reading the request body. The get body chunk message must not be written
     * part way through the response body.
     */
    @Test(timeout = 120000)
    public void testLargeNonBlockingWriteThenReadRequestBody() throws Exception {
        doTestLargeNonBlockingWrite(NonBlockingWriteServlet.ACTION_READ_BODY);
    }


    private void doTestLargeNonBlockingWrite(int action) throws Exception {

        Tomcat tomcat = getTomcatInstance();
        /*
         * The default test connectionTimeout (3s) is also the write timeout. The response is deliberately not read for
         * a while so use a longer timeout to ensure the large write does not time out part way through.
         */
        Assert.assertTrue(tomcat.getConnector().setProperty("connectionTimeout", "60000"));

        // No file system docBase required
        Context ctx = tomcat.addContext("", null);

        NonBlockingWriteServlet servlet = new NonBlockingWriteServlet(action);
        Wrapper wrapper = Tomcat.addServlet(ctx, "nonBlockingWrite", servlet);
        wrapper.setAsyncSupported(true);
        ctx.addServletMappingDecoded("/", "nonBlockingWrite");

        tomcat.start();

        SimpleAjpClient ajpClient = new SimpleAjpClient();
        ajpClient.setPort(getPort());
        ajpClient.connect();

        boolean readBody = action == NonBlockingWriteServlet.ACTION_READ_BODY;
        byte[] requestBodyPacket = new byte[NON_BLOCKING_REQUEST_BODY_PACKET_LENGTH];
        Arrays.fill(requestBodyPacket, (byte) 'R');

        TesterAjpMessage forwardMessage;
        TesterAjpMessage responseHeaders;
        if (readBody) {
            // The request body is sent in two packets. The first is sent with the request headers.
            ajpClient.setMethod("POST");
            forwardMessage = ajpClient.createForwardMessage();
            forwardMessage.addHeader("Content-Length",
                    Integer.toString(2 * NON_BLOCKING_REQUEST_BODY_PACKET_LENGTH));
            forwardMessage.end();
            responseHeaders = ajpClient.sendMessage(forwardMessage, ajpClient.createBodyMessage(requestBodyPacket));
        } else {
            ajpClient.setMethod("GET");
            forwardMessage = ajpClient.createForwardMessage();
            forwardMessage.end();
            responseHeaders = ajpClient.sendMessage(forwardMessage);
        }
        TestAbstractAjpProcessor.validateResponseHeaders(responseHeaders, 200, "200");

        // Don't read the response for a while so the large non-blocking write fills the network buffers
        Thread.sleep(2000);

        long responseBodyLength = 0;
        int flushCount = 0;
        int getBodyChunkCount = 0;
        TesterAjpMessage message = ajpClient.readMessage();
        while (true) {
            byte type = message.readByte();
            if (type == 0x03) {
                // Send body chunk. A zero length chunk is a flush message.
                int length = message.readInt();
                if (length == 0) {
                    Assert.assertEquals("Flush message written part way through the response body",
                            NON_BLOCKING_RESPONSE_BODY_LENGTH, responseBodyLength);
                    flushCount++;
                }
                responseBodyLength += length;
                message = ajpClient.readMessage();
            } else if (type == 0x06) {
                /*
                 * Get body chunk. Messages are parsed in sequence so reaching here means the message was not written
                 * part way through a response body message. Only data still held in the application's response
                 * buffer (not yet passed to the connector when the request body was read) may follow it.
                 */
                Assert.assertTrue("Get body chunk message written part way through the response body at [" +
                        responseBodyLength + "]", responseBodyLength >= NON_BLOCKING_RESPONSE_BODY_LENGTH -
                        servlet.getResponseBufferSize());
                Assert.assertTrue("Unexpected get body chunk message", readBody);
                getBodyChunkCount++;
                // Send the second request body packet
                message = ajpClient.sendMessage(ajpClient.createBodyMessage(requestBodyPacket));
            } else if (type == 0x05) {
                // End response
                Assert.assertEquals("End response message written part way through the response body",
                        NON_BLOCKING_RESPONSE_BODY_LENGTH, responseBodyLength);
                // The connection may be re-used
                Assert.assertEquals(1, message.readByte());
                break;
            } else {
                Assert.fail("Unexpected message type [" + type + "]");
            }
        }

        if (action == NonBlockingWriteServlet.ACTION_FLUSH) {
            Assert.assertTrue(flushCount > 0);
        }
        if (readBody) {
            Assert.assertEquals(1, getBodyChunkCount);
            Assert.assertEquals(2 * NON_BLOCKING_REQUEST_BODY_PACKET_LENGTH, servlet.getRequestBodyLength());
        }

        ajpClient.disconnect();
    }


    /*
     * When a request is rejected before the request body is read, the body packet that the proxy has already sent must
     * not be processed as the start of a new AJP request.
     */
    @Test(timeout = 60000)
    public void testUnreadBodyPacketAfterRejectedRequest() throws Exception {

        Tomcat tomcat = getTomcatInstance();

        // No file system docBase required
        Context ctx = tomcat.addContext("", null);

        RecordingServlet servlet = new RecordingServlet();
        Tomcat.addServlet(ctx, "recording", servlet);
        ctx.addServletMappingDecoded("/", "recording");

        tomcat.start();

        SimpleAjpClient ajpClient = new SimpleAjpClient();
        ajpClient.setPort(getPort());
        ajpClient.connect();

        int bodyLength = 514;
        byte[] body = createInjectedBody(ajpClient, bodyLength);

        // The request is rejected because of the invalid port in the host header
        ajpClient.setMethod("POST");
        ajpClient.setUri("/rejected");
        TesterAjpMessage forwardMessage = ajpClient.createForwardMessage();
        forwardMessage.addHeader("Host", "localhost:xyz");
        forwardMessage.addHeader("Content-Length", Integer.toString(bodyLength));
        forwardMessage.end();

        TesterAjpMessage responseHeaders = ajpClient.sendMessage(forwardMessage, ajpClient.createBodyMessage(body));
        TestAbstractAjpProcessor.validateResponseHeaders(responseHeaders, 400, "400");
        // Any response body followed by the end of response. The connection is not to be re-used.
        readEndAndCloseMessage(ajpClient);

        // The connection should now be closed without any further messages
        try {
            ajpClient.readMessage();
            Assert.fail("Unexpected message received. The connection should have been closed");
        } catch (IOException expected) {
            // Expected
        }

        Assert.assertFalse("The unread body packet was processed as a request: " + servlet.getUris(),
                servlet.getUris().contains("/injected"));

        ajpClient.disconnect();
    }


    /*
     * When a request is rejected while the request headers are being processed, the Content-Length header may not
     * have been processed so the request body is not swallowed. The body packet that the proxy has already sent must
     * not be processed as the start of a new AJP request.
     */
    @Test(timeout = 60000)
    public void testUnreadBodyPacketAfterRejectedRequestHeaders() throws Exception {

        Tomcat tomcat = getTomcatInstance();
        // Reject the request when the second header (the Content-Length) is processed
        Assert.assertTrue(tomcat.getConnector().setProperty("maxHeaderCount", "1"));

        // No file system docBase required
        Context ctx = tomcat.addContext("", null);

        RecordingServlet servlet = new RecordingServlet();
        Tomcat.addServlet(ctx, "recording", servlet);
        ctx.addServletMappingDecoded("/", "recording");

        tomcat.start();

        SimpleAjpClient ajpClient = new SimpleAjpClient();
        ajpClient.setPort(getPort());
        ajpClient.connect();

        int bodyLength = 514;
        byte[] body = createInjectedBody(ajpClient, bodyLength);

        // The request is rejected because there are too many headers
        ajpClient.setMethod("POST");
        ajpClient.setUri("/rejected");
        TesterAjpMessage forwardMessage = ajpClient.createForwardMessage();
        forwardMessage.addHeader("X-Rejected", "true");
        forwardMessage.addHeader("Content-Length", Integer.toString(bodyLength));
        forwardMessage.end();

        TesterAjpMessage responseHeaders = ajpClient.sendMessage(forwardMessage, ajpClient.createBodyMessage(body));
        TestAbstractAjpProcessor.validateResponseHeaders(responseHeaders, 500, "500");
        // Any response body followed by the end of response. The connection is not to be re-used.
        readEndAndCloseMessage(ajpClient);

        // The connection should now be closed without any further messages
        try {
            ajpClient.readMessage();
            Assert.fail("Unexpected message received. The connection should have been closed");
        } catch (IOException expected) {
            // Expected
        }

        Assert.assertFalse("The unread body packet was processed as a request: " + servlet.getUris(),
                servlet.getUris().contains("/injected"));
        Assert.assertFalse("The rejected request was processed: " + servlet.getUris(),
                servlet.getUris().contains("/rejected"));

        ajpClient.disconnect();
    }


    /*
     * When a request that declares a request body is rejected before the body is read, the processing thread must not
     * block waiting for a body packet that the proxy may never send (e.g. because the end user never provided the
     * request body). The response must be completed and the connection closed without the body being sent.
     */
    @Test(timeout = 60000)
    public void testMissingBodyAfterRejectedRequest() throws Exception {

        Tomcat tomcat = getTomcatInstance();
        // Use a long timeout so a blocked processing thread is clearly detectable
        Assert.assertTrue(tomcat.getConnector().setProperty("connectionTimeout", "30000"));

        // No file system docBase required
        Context ctx = tomcat.addContext("", null);

        RecordingServlet servlet = new RecordingServlet();
        Tomcat.addServlet(ctx, "recording", servlet);
        ctx.addServletMappingDecoded("/", "recording");

        tomcat.start();

        SimpleAjpClient ajpClient = new SimpleAjpClient();
        ajpClient.setPort(getPort());
        ajpClient.connect();

        // The request is rejected because of the invalid port in the host header
        ajpClient.setMethod("POST");
        ajpClient.setUri("/rejected");
        TesterAjpMessage forwardMessage = ajpClient.createForwardMessage();
        forwardMessage.addHeader("Host", "localhost:xyz");
        forwardMessage.addHeader("Content-Length", "10");
        forwardMessage.end();

        long start = System.nanoTime();

        // Only the request headers are sent. The request body packet is never sent.
        TesterAjpMessage responseHeaders = ajpClient.sendMessage(forwardMessage);
        TestAbstractAjpProcessor.validateResponseHeaders(responseHeaders, 400, "400");
        // Any response body followed by the end of response. The connection is not to be re-used.
        readEndAndCloseMessage(ajpClient);

        // The response must be completed without waiting for the request body
        long durationMillis = (System.nanoTime() - start) / 1000000;
        Assert.assertTrue("The processing thread blocked waiting for the request body for [" + durationMillis + "] ms",
                durationMillis < 10000);

        // The connection should now be closed without any further messages
        try {
            ajpClient.readMessage();
            Assert.fail("Unexpected message received. The connection should have been closed");
        } catch (IOException expected) {
            // Expected
        }

        Assert.assertFalse("The rejected request was processed: " + servlet.getUris(),
                servlet.getUris().contains("/rejected"));

        ajpClient.disconnect();
    }


    /*
     * Build the body of the first body packet so that, if it is read as the next AJP message, it is a valid forward
     * request for /injected. The two byte chunk length (514 = 0x0202) is read as the message type (FORWARD_REQUEST) and
     * the method (GET) and the data that follows is read as the remainder of the forward request.
     */
    private static byte[] createInjectedBody(SimpleAjpClient ajpClient, int bodyLength) {
        ajpClient.setMethod("GET");
        ajpClient.setUri("/injected");
        TesterAjpMessage injectedMessage = ajpClient.createForwardMessage();
        injectedMessage.end();
        byte[] injectedBuffer = injectedMessage.getBuffer();
        // Skip the 4 byte header, the message type and the method
        int injectedLength = injectedMessage.getLen() - 6;
        Assert.assertTrue(injectedLength <= bodyLength);
        byte[] body = new byte[bodyLength];
        System.arraycopy(injectedBuffer, 6, body, 0, injectedLength);
        return body;
    }


    /*
     * Reads any response body chunks followed by the end of response message and checks that the end of response
     * message indicates that the connection is not to be re-used.
     */
    private static void readEndAndCloseMessage(SimpleAjpClient ajpClient) throws IOException {
        TesterAjpMessage message = ajpClient.readMessage();
        byte type = message.getByte();
        // Skip any response body chunks
        while (type == 0x03) {
            message = ajpClient.readMessage();
            type = message.getByte();
        }
        // End of response
        Assert.assertEquals(0x05, type);
        // The connection is not to be re-used
        Assert.assertEquals(0x00, message.getByte());
    }


    static final class RecordingServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        private final List<String> uris = new CopyOnWriteArrayList<>();

        @Override
        protected void service(HttpServletRequest req, HttpServletResponse resp) throws IOException {
            uris.add(req.getRequestURI());
            resp.setContentType("text/plain");
            resp.getWriter().print("OK");
        }

        List<String> getUris() {
            return uris;
        }
    }


    /*
     * Writes the whole response body with a single non-blocking write and then, without waiting for that write to
     * complete, completes the response, flushes the response or reads the request body.
     */
    static final class NonBlockingWriteServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        static final int ACTION_COMPLETE = 0;
        static final int ACTION_FLUSH = 1;
        static final int ACTION_READ_BODY = 2;

        private final int action;

        private volatile long requestBodyLength = -1;

        private volatile int responseBufferSize = -1;

        NonBlockingWriteServlet(int action) {
            this.action = action;
        }

        @Override
        protected void service(final HttpServletRequest req, final HttpServletResponse resp) throws IOException {
            final AsyncContext asyncContext = req.startAsync();
            resp.setContentType("application/octet-stream");
            responseBufferSize = resp.getBufferSize();
            final ServletOutputStream os = resp.getOutputStream();
            os.setWriteListener(new WriteListener() {

                private boolean written = false;

                @Override
                public void onWritePossible() throws IOException {
                    if (written) {
                        return;
                    }
                    written = true;

                    byte[] body = new byte[NON_BLOCKING_RESPONSE_BODY_LENGTH];
                    Arrays.fill(body, (byte) 'X');
                    // A single, large non-blocking write. Most of this will be buffered.
                    os.write(body);

                    if (action == ACTION_FLUSH) {
                        resp.flushBuffer();
                    } else if (action == ACTION_READ_BODY) {
                        InputStream is = req.getInputStream();
                        byte[] buf = new byte[1024];
                        long total = 0;
                        int read;
                        while (total < req.getContentLength() && (read = is.read(buf)) > -1) {
                            total += read;
                        }
                        requestBodyLength = total;
                    }

                    asyncContext.complete();
                }

                @Override
                public void onError(Throwable throwable) {
                    asyncContext.complete();
                }
            });
        }

        long getRequestBodyLength() {
            return requestBodyLength;
        }

        int getResponseBufferSize() {
            return responseBufferSize;
        }
    }
}

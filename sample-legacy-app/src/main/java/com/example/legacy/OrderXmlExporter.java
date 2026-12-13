package com.example.legacy;

import javax.xml.bind.JAXBContext;
import javax.xml.bind.Marshaller;
import javax.activation.DataHandler;
import javax.annotation.PostConstruct;
import javax.annotation.processing.Processor; // JDK annotation processing, not removed
import javax.transaction.xa.XAResource; // part of java.sql, not removed
import sun.misc.BASE64Encoder;

/**
 * Commented-out legacy code must not be reported:
 * import javax.xml.ws.Service;
 */
public class OrderXmlExporter {

    private JAXBContext context;
    private DataHandler attachment;
    private Processor processor;
    private XAResource xaResource;

    @PostConstruct
    public void init() throws Exception {
        context = JAXBContext.newInstance(String.class);
    }

    public String encode(byte[] payload) {
        return new BASE64Encoder().encode(payload);
    }

    public Marshaller marshaller() throws Exception {
        return context.createMarshaller();
    }
}

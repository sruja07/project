package com.project.cyberpro.importer;

/**
 * A plugin that understands one scanner output format (Faraday "plugin").
 */
public interface ReportParser {

    // Short id, e.g. "nmap"
    String getId();

    // Display name, e.g. "Nmap XML"
    String getName();

    // Accepted file types shown in the UI, e.g. ".xml"
    String getExtensions();

    /**
     * @param fileName uploaded file name (lower-case)
     * @param head     first few KB of the file as text, used for auto-detection
     */
    boolean canParse(String fileName, String head);

    ParsedReport parse(byte[] content) throws Exception;
}

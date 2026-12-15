import logging

logger = logging.getLogger(__name__)

def record_activity(customer):
    contact = customer.email
    logger.info("update %s", contact)

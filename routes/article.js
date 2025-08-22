const express = require('express');
const router = express.Router();
const mongoose = require('mongoose');
const { authenticateToken, allowGuest, requirePermission } = require('../middleware/auth');

const Article = mongoose.model('Articles');

// GET: Obtener todos los artículos (Permitir guests)
router.get('/', async (req, res) => {
    try {
        const articles = await Article.find({});
        
        const salida = {
            status_code: 200,
            status_message: 'Ok',
            count: articles.length,
            data: articles.length === 0 ? { message: 'No articles found' } : articles
        };
        
        res.set('Content-Type', 'application/json').status(200).send(salida);
    } catch (err) {
        const salida = {
            status_code: 500,
            status_message: 'Internal Server Error',
            data: { message: err.message }
        };
        res.set('Content-Type', 'application/json').status(500).send(salida);
    }
});

// GET: Obtener un artículo por ID (Permitir guests)
router.get('/:id', async (req, res) => {
    try {
        const article = await Article.findById(req.params.id);
        
        if (!article) {
            return res.status(404).json({
                status_code: 404,
                status_message: 'Not Found',
                data: { message: 'Article not found' }
            });
        }

        const salida = {
            status_code: 200,
            status_message: 'Ok',
            data: article
        };
        
        res.set('Content-Type', 'application/json').status(200).send(salida);
    } catch (err) {
        const salida = {
            status_code: 500,
            status_message: 'Internal Server Error',
            data: { message: err.message }
        };
        res.set('Content-Type', 'application/json').status(500).send(salida);
    }
});

// POST: Crear artículo (Requiere permiso articles.create - MODERATOR+)
router.post('/', authenticateToken, requirePermission('articles.create'), async (req, res) => {
    try {
        const { title, description, body, author } = req.body;

        // Validar campos requeridos
        if (!title || !description || !body || !author) {
            return res.status(400).json({
                status_code: 400,
                status_message: 'Bad Request',
                data: { message: 'Title, description, body and author are required' }
            });
        }

        const newArticle = new Article({
            title,
            description,
            body,
            author
        });

        await newArticle.save();

        const salida = {
            status_code: 201,
            status_message: 'Created',
            data: {
                message: 'Article created successfully',
                article: newArticle
            }
        };
        
        res.set('Content-Type', 'application/json').status(201).send(salida);
    } catch (err) {
        const salida = {
            status_code: 500,
            status_message: 'Internal Server Error',
            data: { message: err.message }
        };
        res.set('Content-Type', 'application/json').status(500).send(salida);
    }
});

// PUT: Actualizar artículo (Requiere permiso articles.update - MODERATOR+)
router.put('/:id', authenticateToken, requirePermission('articles.update'), async (req, res) => {
    try {
        const { title, description, body, author } = req.body;
        const articleId = req.params.id;

        const updateData = {};
        if (title) updateData.title = title;
        if (description) updateData.description = description;
        if (body) updateData.body = body;
        if (author) updateData.author = author;

        const updatedArticle = await Article.findByIdAndUpdate(
            articleId,
            updateData,
            { new: true, runValidators: true }
        );

        if (!updatedArticle) {
            return res.status(404).json({
                status_code: 404,
                status_message: 'Not Found',
                data: { message: 'Article not found' }
            });
        }

        const salida = {
            status_code: 200,
            status_message: 'Updated',
            data: {
                message: 'Article updated successfully',
                article: updatedArticle
            }
        };
        
        res.set('Content-Type', 'application/json').status(200).send(salida);
    } catch (err) {
        const salida = {
            status_code: 500,
            status_message: 'Internal Server Error',
            data: { message: err.message }
        };
        res.set('Content-Type', 'application/json').status(500).send(salida);
    }
});

// DELETE: Eliminar artículo (Requiere permiso articles.delete - MODERATOR+)
router.delete('/:id', authenticateToken, requirePermission('articles.delete'), async (req, res) => {
    try {
        const deletedArticle = await Article.findByIdAndDelete(req.params.id);

        if (!deletedArticle) {
            return res.status(404).json({
                status_code: 404,
                status_message: 'Not Found',
                data: { message: 'Article not found' }
            });
        }

        const salida = {
            status_code: 200,
            status_message: 'Deleted',
            data: { message: `Article "${deletedArticle.title}" deleted successfully` }
        };
        
        res.set('Content-Type', 'application/json').status(200).send(salida);
    } catch (err) {
        const salida = {
            status_code: 500,
            status_message: 'Internal Server Error',
            data: { message: err.message }
        };
        res.set('Content-Type', 'application/json').status(500).send(salida);
    }
});

module.exports = router;